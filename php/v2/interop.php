<?php
declare(strict_types=1);

use Licat\Cryptox\V2\Cryptox;

require_once __DIR__ . '/Cryptox.php';

$mode = $argv[1] ?? '';
$password = 'cryptox-v2-cross-language-test-passphrase';
$plaintext = 'Cryptox v2 interoperability — 你好 🔐';

if ($mode === 'emit') {
    $result = Cryptox::encryptText($plaintext, ['password' => $password, 'createShareKey' => true]);
    echo json_encode(['envelope' => $result['envelope'], 'plaintext' => $plaintext, 'password' => $password, 'shareKey' => $result['shareKey']], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
} elseif ($mode === 'decrypt') {
    $input = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
    $byPassword = Cryptox::decryptText($input['envelope'], ['password' => $input['password']]);
    $byShare = Cryptox::decryptText($input['envelope'], ['shareKey' => $input['shareKey']]);
    if ($byPassword !== $input['plaintext'] || $byShare !== $input['plaintext']) {
        fwrite(STDERR, "PHP interoperability mismatch\n");
        exit(1);
    }
} else {
    fwrite(STDERR, "Expected emit or decrypt\n");
    exit(2);
}
