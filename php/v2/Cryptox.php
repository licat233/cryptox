<?php
declare(strict_types=1);

namespace Licat\Cryptox\V2;

final class CryptoxException extends \RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message)
    {
        parent::__construct($message);
    }
}

final class Cryptox
{
    public const VERSION = 2;
    public const ALGORITHM = 'A256GCM';
    public const DEFAULT_ITERATIONS = 600000;
    public const MIN_ITERATIONS = 600000;
    public const MAX_ITERATIONS = 1000000;
    public const MAX_KEY_SLOTS = 16;
    private const CONTENT_AAD = 'cryptox:v2:content:A256GCM';

    private static function fail(string $code, string $message): never
    {
        throw new CryptoxException($code, $message);
    }

    private static function b64urlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function b64urlDecode(mixed $value, ?int $expectedLength = null, string $field = 'value'): string
    {
        if ($value === '' && $expectedLength === null && str_ends_with($field, 'ciphertext')) {
            return '';
        }
        if (!is_string($value) || !preg_match('/^[A-Za-z0-9_-]+$/D', $value) || strlen($value) % 4 === 1) {
            self::fail('ERR_INVALID_ENVELOPE', "Invalid Base64URL field: {$field}");
        }
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        if ($decoded === false || self::b64urlEncode($decoded) !== $value
            || ($expectedLength !== null && strlen($decoded) !== $expectedLength)) {
            self::fail('ERR_INVALID_ENVELOPE', "Invalid length or encoding for {$field}");
        }
        return $decoded;
    }

    private static function randomBytes(int $length): string
    {
        try {
            return random_bytes($length);
        } catch (\Throwable) {
            self::fail('ERR_CRYPTO_UNAVAILABLE', 'Secure random number generation is unavailable');
        }
    }

    private static function slotAad(array $slot): string
    {
        $descriptor = $slot['type'] === 'password'
            ? 'PBKDF2-SHA256:' . $slot['kdf']['iterations'] . ':' . $slot['kdf']['salt']
            : 'RAW-256';
        return 'cryptox:v2:keywrap:A256GCM:' . $slot['id'] . ':' . $slot['type'] . ':' . $descriptor;
    }

    private static function encryptGcm(string $key, string $plaintext, string $aad): array
    {
        $iv = self::randomBytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ciphertext === false || strlen($tag) !== 16) {
            self::fail('ERR_CRYPTO_UNAVAILABLE', 'AES-256-GCM encryption failed');
        }
        return [
            'iv' => self::b64urlEncode($iv),
            'ciphertext' => self::b64urlEncode($ciphertext),
            'tag' => self::b64urlEncode($tag),
        ];
    }

    private static function decryptGcm(string $key, array $data, string $aad): string
    {
        $iv = self::b64urlDecode($data['iv'] ?? null, 12, 'iv');
        $ciphertext = self::b64urlDecode($data['ciphertext'] ?? null, null, 'ciphertext');
        $tag = self::b64urlDecode($data['tag'] ?? null, 16, 'tag');
        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if ($plaintext === false) {
            self::fail('ERR_DECRYPT_FAILED', 'Decryption failed: wrong credential or modified data');
        }
        return $plaintext;
    }

    private static function derivePasswordKey(string $password, string $salt, int $iterations): string
    {
        if ($password === '') self::fail('ERR_INVALID_ARGUMENT', 'Password must be a non-empty string');
        if ($iterations < self::MIN_ITERATIONS || $iterations > self::MAX_ITERATIONS) {
            self::fail('ERR_INVALID_ENVELOPE', 'Unsupported or unsafe PBKDF2 parameters');
        }
        return hash_pbkdf2('sha256', $password, $salt, $iterations, 32, true);
    }

    private static function parseEnvelope(array|string $input): array
    {
        if (is_string($input)) {
            try {
                $input = json_decode($input, true, 512, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                self::fail('ERR_INVALID_ENVELOPE', 'Envelope is not valid JSON');
            }
        }
        if (!is_array($input)) self::fail('ERR_INVALID_ENVELOPE', 'Envelope must be an object');
        return $input;
    }

    private static function validateEnvelope(array $envelope): void
    {
        if (($envelope['v'] ?? null) !== self::VERSION || ($envelope['alg'] ?? null) !== self::ALGORITHM) {
            self::fail('ERR_UNSUPPORTED_VERSION', 'Unsupported Cryptox envelope version or algorithm');
        }
        if (!isset($envelope['content']) || !is_array($envelope['content']) || !isset($envelope['keySlots']) || !is_array($envelope['keySlots'])) {
            self::fail('ERR_INVALID_ENVELOPE', 'Missing content or keySlots section');
        }
        self::b64urlDecode($envelope['content']['iv'] ?? null, 12, 'content.iv');
        self::b64urlDecode($envelope['content']['ciphertext'] ?? null, null, 'content.ciphertext');
        self::b64urlDecode($envelope['content']['tag'] ?? null, 16, 'content.tag');
        $count = count($envelope['keySlots']);
        if ($count < 1 || $count > self::MAX_KEY_SLOTS) {
            self::fail('ERR_INVALID_ENVELOPE', 'keySlots must contain between 1 and 16 entries');
        }
        $seen = [];
        foreach ($envelope['keySlots'] as $slot) {
            if (!is_array($slot) || !in_array($slot['type'] ?? null, ['password', 'share'], true)) {
                self::fail('ERR_INVALID_ENVELOPE', 'Invalid key slot');
            }
            $id = self::b64urlDecode($slot['id'] ?? null, 16, 'keySlots.id');
            $encodedId = $slot['id'];
            if (isset($seen[$encodedId])) self::fail('ERR_INVALID_ENVELOPE', 'Duplicate key slot id');
            $seen[$encodedId] = true;
            if (!isset($slot['wrap']) || !is_array($slot['wrap'])) self::fail('ERR_INVALID_ENVELOPE', 'Missing key wrap data');
            self::b64urlDecode($slot['wrap']['iv'] ?? null, 12, 'keySlots.wrap.iv');
            self::b64urlDecode($slot['wrap']['ciphertext'] ?? null, 32, 'keySlots.wrap.ciphertext');
            self::b64urlDecode($slot['wrap']['tag'] ?? null, 16, 'keySlots.wrap.tag');
            if ($slot['type'] === 'password') {
                $kdf = $slot['kdf'] ?? null;
                if (!is_array($kdf) || ($kdf['name'] ?? null) !== 'PBKDF2' || ($kdf['hash'] ?? null) !== 'SHA-256'
                    || !is_int($kdf['iterations'] ?? null) || $kdf['iterations'] < self::MIN_ITERATIONS || $kdf['iterations'] > self::MAX_ITERATIONS) {
                    self::fail('ERR_INVALID_ENVELOPE', 'Unsupported or unsafe PBKDF2 parameters');
                }
                self::b64urlDecode($kdf['salt'] ?? null, 16, 'keySlots.kdf.salt');
            } elseif (array_key_exists('kdf', $slot)) {
                self::fail('ERR_INVALID_ENVELOPE', 'Raw key slots must not contain KDF parameters');
            }
        }
    }

    private static function makeSlot(string $dek, string $type, string $credential, int $iterations = self::DEFAULT_ITERATIONS): array
    {
        $slot = ['id' => self::b64urlEncode(self::randomBytes(16)), 'type' => $type];
        if ($type === 'password') {
            if ($credential === '') self::fail('ERR_INVALID_ARGUMENT', 'Password must be a non-empty string');
            if ($iterations < self::MIN_ITERATIONS || $iterations > self::MAX_ITERATIONS) {
                self::fail('ERR_INVALID_ARGUMENT', 'PBKDF2 iterations must be between 600000 and 1000000');
            }
            $salt = self::randomBytes(16);
            $slot['kdf'] = ['name' => 'PBKDF2', 'hash' => 'SHA-256', 'iterations' => $iterations, 'salt' => self::b64urlEncode($salt)];
            $kek = self::derivePasswordKey($credential, $salt, $iterations);
        } else {
            $kek = self::b64urlDecode($credential, 32, $type . 'Key');
        }
        $slot['wrap'] = self::encryptGcm($kek, $dek, self::slotAad($slot));
        return $slot;
    }

    private static function unlockDek(array $envelope, array $credentials): string
    {
        self::validateEnvelope($envelope);
        $candidates = [];
        if (isset($credentials['shareKey'])) {
            $value = is_array($credentials['shareKey']) ? $credentials['shareKey'] : ['slotId' => ($credentials['slotId'] ?? ''), 'key' => $credentials['shareKey']];
            $candidates[] = ['type' => 'share', 'slotId' => $value['slotId'] ?? '', 'key' => $value['key'] ?? null];
        }
        if (array_key_exists('password', $credentials)) $candidates[] = ['type' => 'password', 'slotId' => $credentials['slotId'] ?? '', 'key' => $credentials['password']];
        if (isset($candidates[0]) && $candidates[0]['type'] === 'share' && $candidates[0]['slotId'] === '') self::fail('ERR_INVALID_ARGUMENT', 'Share-key credentials require the matching slotId');
        if ($candidates === []) self::fail('ERR_INVALID_ARGUMENT', 'Provide a password or shareKey credential');

        foreach ($candidates as $candidate) {
            $passwordSlotUsed = false;
            foreach ($envelope['keySlots'] as $slot) {
                if ($slot['type'] !== $candidate['type'] || ($candidate['slotId'] !== '' && $slot['id'] !== $candidate['slotId'])) continue;
                if ($candidate['type'] === 'password' && $candidate['slotId'] === '' && $passwordSlotUsed) break;
                if ($candidate['type'] === 'password' && $candidate['slotId'] === '') $passwordSlotUsed = true;
                try {
                    $kek = $candidate['type'] === 'password'
                        ? self::derivePasswordKey((string)$candidate['key'], self::b64urlDecode($slot['kdf']['salt'], 16, 'salt'), $slot['kdf']['iterations'])
                        : self::b64urlDecode($candidate['key'], 32, $candidate['type'] . 'Key');
                    return self::decryptGcm($kek, $slot['wrap'], self::slotAad($slot));
                } catch (CryptoxException $error) {
                    if ($error->errorCode === 'ERR_INVALID_ARGUMENT') throw $error;
                }
            }
        }
        self::fail('ERR_DECRYPT_FAILED', 'Decryption failed: wrong credential or modified data');
    }

    public static function encryptText(string $plaintext, array $options): array
    {
        if (preg_match('//u', $plaintext) !== 1) self::fail('ERR_INVALID_ARGUMENT', 'Plaintext must be valid UTF-8');
        $iterations = $options['iterations'] ?? self::DEFAULT_ITERATIONS;
        if (!is_int($iterations) || $iterations < self::MIN_ITERATIONS || $iterations > self::MAX_ITERATIONS) {
            self::fail('ERR_INVALID_ARGUMENT', 'PBKDF2 iterations must be between 600000 and 1000000');
        }
        if (array_key_exists('password', $options) && (!is_string($options['password']) || $options['password'] === '')) self::fail('ERR_INVALID_ARGUMENT', 'Password must be a non-empty string');
        $hasPassword = array_key_exists('password', $options);
        $hasShare = ($options['createShareKey'] ?? false) === true || array_key_exists('shareKey', $options);
        if (array_key_exists('shareKey', $options) && (!is_string($options['shareKey']) || $options['shareKey'] === '')) self::fail('ERR_INVALID_ARGUMENT', 'shareKey must be a 32-byte Base64URL key');
        if (!$hasPassword && !$hasShare) self::fail('ERR_INVALID_ARGUMENT', 'Provide a password or share key');
        if (($options['createShareKey'] ?? false) === true && array_key_exists('shareKey', $options)) self::fail('ERR_INVALID_ARGUMENT', 'Use createShareKey or shareKey, not both');

        $dek = self::randomBytes(32);
        $envelope = ['v' => self::VERSION, 'alg' => self::ALGORITHM, 'content' => self::encryptGcm($dek, $plaintext, self::CONTENT_AAD), 'keySlots' => []];
        $result = ['envelope' => $envelope];
        if ($hasPassword) {
            $slot = self::makeSlot($dek, 'password', $options['password'], $iterations);
            $result['envelope']['keySlots'][] = $slot;
            $result['passwordSlotId'] = $slot['id'];
        }
        if ($hasShare) {
            $key = $options['shareKey'] ?? self::b64urlEncode(self::randomBytes(32));
            $slot = self::makeSlot($dek, 'share', $key);
            $result['envelope']['keySlots'][] = $slot;
            $result['shareKey'] = ['slotId' => $slot['id'], 'key' => $key];
        }
        return $result;
    }

    public static function decryptText(array|string $input, array $credentials): string
    {
        $envelope = self::parseEnvelope($input);
        $dek = self::unlockDek($envelope, $credentials);
        $plaintext = self::decryptGcm($dek, $envelope['content'], self::CONTENT_AAD);
        if (preg_match('//u', $plaintext) !== 1) self::fail('ERR_DECRYPT_FAILED', 'Decrypted content is not valid UTF-8');
        return $plaintext;
    }

    public static function encryptJson(mixed $value, array $options): array
    {
        try { $json = json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR); }
        catch (\JsonException) { self::fail('ERR_INVALID_ARGUMENT', 'Value cannot be represented as JSON'); }
        return self::encryptText($json, $options);
    }

    public static function decryptJson(array|string $input, array $credentials): mixed
    {
        $plaintext = self::decryptText($input, $credentials);
        try { return json_decode($plaintext, true, 512, JSON_THROW_ON_ERROR); }
        catch (\JsonException) { self::fail('ERR_DECRYPT_FAILED', 'Decrypted content is not valid JSON'); }
    }

    public static function addPassword(array|string $input, array $credentials, string $password, int $iterations = self::DEFAULT_ITERATIONS): array
    {
        $envelope = self::parseEnvelope($input);
        $dek = self::unlockDek($envelope, $credentials);
        if (count($envelope['keySlots']) >= self::MAX_KEY_SLOTS) self::fail('ERR_LIMIT_EXCEEDED', 'Maximum key slot count reached');
        $slot = self::makeSlot($dek, 'password', $password, $iterations);
        $envelope['keySlots'][] = $slot;
        return ['envelope' => $envelope, 'slotId' => $slot['id']];
    }

    public static function addShareKey(array|string $input, array $credentials, ?string $suppliedKey = null): array
    {
        $envelope = self::parseEnvelope($input);
        $dek = self::unlockDek($envelope, $credentials);
        if (count($envelope['keySlots']) >= self::MAX_KEY_SLOTS) self::fail('ERR_LIMIT_EXCEEDED', 'Maximum key slot count reached');
        $key = $suppliedKey ?? self::b64urlEncode(self::randomBytes(32));
        $slot = self::makeSlot($dek, 'share', $key);
        $envelope['keySlots'][] = $slot;
        return ['envelope' => $envelope, 'shareKey' => ['slotId' => $slot['id'], 'key' => $key]];
    }


    public static function removeKeySlot(array|string $input, array $credentials, string $slotId): array
    {
        $envelope = self::parseEnvelope($input);
        self::unlockDek($envelope, $credentials);
        $before = count($envelope['keySlots']);
        $envelope['keySlots'] = array_values(array_filter($envelope['keySlots'], static fn(array $slot): bool => $slot['id'] !== $slotId));
        if (count($envelope['keySlots']) === $before) self::fail('ERR_INVALID_ARGUMENT', 'Key slot not found');
        if ($envelope['keySlots'] === []) self::fail('ERR_INVALID_ARGUMENT', 'An envelope must retain at least one key slot');
        return $envelope;
    }

    public static function generateKey(): string
    {
        return self::b64urlEncode(self::randomBytes(32));
    }

    public static function createShareFragment(array $shareKey): string
    {
        self::b64urlDecode($shareKey['slotId'] ?? null, 16, 'shareKey.slotId');
        self::b64urlDecode($shareKey['key'] ?? null, 32, 'shareKey.key');
        return '#cx2=' . $shareKey['slotId'] . '.' . $shareKey['key'];
    }

    public static function parseShareFragment(string $fragment): array
    {
        if (!preg_match('/^#?cx2=([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/D', $fragment, $matches)) {
            self::fail('ERR_INVALID_ARGUMENT', 'Invalid Cryptox share fragment');
        }
        self::b64urlDecode($matches[1], 16, 'shareFragment.slotId');
        self::b64urlDecode($matches[2], 32, 'shareFragment.key');
        return ['slotId' => $matches[1], 'key' => $matches[2]];
    }

    public static function buildShareUrl(string $url, array $shareKey): string
    {
        return explode('#', $url, 2)[0] . self::createShareFragment($shareKey);
    }

    public static function serializeEnvelope(array $envelope, bool $pretty = false): string
    {
        self::validateEnvelope($envelope);
        return json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR | ($pretty ? JSON_PRETTY_PRINT : 0));
    }
}
