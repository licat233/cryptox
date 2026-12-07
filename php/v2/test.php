<?php
declare(strict_types=1);

use Licat\Cryptox\V2\Cryptox;
use Licat\Cryptox\V2\CryptoxException;

require_once __DIR__ . '/Cryptox.php';

$vector = json_decode(file_get_contents(__DIR__ . '/../../spec/v2/TEST-VECTORS.json'), true, 512, JSON_THROW_ON_ERROR);
$plain = $vector['plaintextUtf8'];

assert(Cryptox::decryptText($vector['envelope'], ['password' => $vector['password']]) === $plain);
$shareSlot = array_values(array_filter($vector['envelope']['keySlots'], fn(array $slot): bool => $slot['type'] === 'share'))[0];
assert(Cryptox::decryptText($vector['envelope'], ['shareKey' => ['slotId' => $shareSlot['id'], 'key' => $vector['shareKey']]]) === $plain);

$encrypted = Cryptox::encryptText('Licat PHP 测试 🔐', ['password' => 'a long test passphrase', 'createShareKey' => true]);
assert(Cryptox::decryptText($encrypted['envelope'], ['password' => 'a long test passphrase']) === 'Licat PHP 测试 🔐');
assert(Cryptox::decryptText($encrypted['envelope'], ['shareKey' => $encrypted['shareKey']]) === 'Licat PHP 测试 🔐');

$json = Cryptox::encryptJSON(['hello' => '世界', 'count' => 2], ['password' => 'json-passphrase']);
assert(Cryptox::decryptJSON($json['envelope'], ['password' => 'json-passphrase']) === ['hello' => '世界', 'count' => 2]);

$failed = false;
try {
    Cryptox::decryptText($vector['envelope'], ['password' => 'wrong password']);
} catch (CryptoxException $error) {
    $failed = $error->errorCode === 'ERR_DECRYPT_FAILED';
}
assert($failed, 'Wrong password must fail authentication');

$changed = $vector['envelope'];
$changed['content']['tag'][0] = $changed['content']['tag'][0] === 'A' ? 'B' : 'A';
$failed = false;
try {
    Cryptox::decryptText($changed, ['password' => $vector['password']]);
} catch (CryptoxException $error) {
    $failed = $error->errorCode === 'ERR_DECRYPT_FAILED';
}
assert($failed, 'Modified authentication tag must fail');

$added = Cryptox::addShareKey($encrypted['envelope'], ['password' => 'a long test passphrase']);
assert(Cryptox::decryptText($added['envelope'], ['shareKey' => $added['shareKey']]) === 'Licat PHP 测试 🔐');
$removed = Cryptox::removeKeySlot($added['envelope'], ['password' => 'a long test passphrase'], $added['shareKey']['slotId']);
assert(Cryptox::decryptText($removed, ['password' => 'a long test passphrase']) === 'Licat PHP 测试 🔐');

$fragment = Cryptox::createShareFragment($encrypted['shareKey']);
assert(Cryptox::parseShareFragment($fragment) === $encrypted['shareKey']);
$customKey = Cryptox::generateKey();
$custom = Cryptox::encryptText('custom key', ['shareKey' => $customKey]);
assert(Cryptox::decryptText($custom['envelope'], ['shareKey' => $custom['shareKey']]) === 'custom key');
$withPassword = Cryptox::addPassword($custom['envelope'], ['shareKey' => $custom['shareKey']], 'added-password');
assert(Cryptox::decryptText($withPassword['envelope'], ['password' => 'added-password']) === 'custom key');

$failed = false;
try {
    Cryptox::decryptText($vector['envelope'], ['shareKey' => $vector['shareKey']]);
} catch (CryptoxException $error) {
    $failed = $error->errorCode === 'ERR_INVALID_ARGUMENT';
}
assert($failed, 'Share-key credentials must identify their key slot');

$empty = Cryptox::encryptText('', ['password' => 'empty-text-passphrase']);
assert(Cryptox::decryptText($empty['envelope'], ['password' => 'empty-text-passphrase']) === '');

echo "Cryptox PHP v2 tests passed\n";
