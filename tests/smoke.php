<?php
declare(strict_types=1);
require __DIR__ . '/../vendor/autoload.php';

use Pillow\Crypto;
use Pillow\Steganography;

function check(bool $condition): void {
    if (!$condition) throw new RuntimeException('Assertion failed');
}
function rejects(callable $fn, string $type): void {
    try { $fn(); } catch (Throwable $e) {
        if ($e instanceof $type) return;
        throw $e;
    }
    throw new RuntimeException('Expected exception: ' . $type);
}

$key = Crypto::generateKey();
$message = "Hello, world!\x00" . random_bytes(32);
$payload = Crypto::encrypt($message, $key);
check(Crypto::decrypt($payload, $key) === $message);
check(Crypto::encrypt($message, $key) !== $payload);
rejects(fn() => Crypto::decrypt($payload, Crypto::generateKey()), RuntimeException::class);
$payload[30] = chr(ord($payload[30]) ^ 1);
rejects(fn() => Crypto::decrypt($payload, $key), RuntimeException::class);
rejects(fn() => Crypto::encrypt('test', 'short'), InvalidArgumentException::class);

$input = tempnam(sys_get_temp_dir(), 'plw');
$output = tempnam(sys_get_temp_dir(), 'plw');
try {
    $image = imagecreatetruecolor(64, 64);
    imagefill($image, 0, 0, imagecolorallocate($image, 100, 150, 200));
    imagepng($image, $input);
    $carrier = Steganography::open($input);
    rejects(fn() => $carrier->decrypt($key), RuntimeException::class);
    rejects(fn() => $carrier->encrypt(str_repeat('a', $carrier->capacity() + 1), $key), LengthException::class);
    foreach ([$message, '', str_repeat('x', $carrier->capacity())] as $value) {
        Steganography::open($input)->encrypt($value, $key)->save($output);
        check(Steganography::open($output)->decrypt($key) === $value);
        rejects(fn() => Steganography::open($output)->decrypt(Crypto::generateKey()), RuntimeException::class);
    }
} finally {
    unlink($input);
    unlink($output);
}
echo "All smoke tests passed.\n";
