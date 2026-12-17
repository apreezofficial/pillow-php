<?php
declare(strict_types=1);

namespace Pillow;

final class Crypto
{
    public static function generateKey(): string
    {
        return sodium_crypto_aead_xchacha20poly1305_ietf_keygen();
    }

    public static function encrypt(string $message, string $key): string
    {
        self::validateKey($key);
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $message, 'pillow-php:v1', $nonce, $key
        );
    }

    public static function decrypt(string $payload, string $key): string
    {
        self::validateKey($key);
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if (strlen($payload) < $n + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            throw new \RuntimeException('Invalid encrypted payload.');
        }
        $message = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($payload, $n), 'pillow-php:v1', substr($payload, 0, $n), $key
        );
        if ($message === false) {
            throw new \RuntimeException('Authentication failed.');
        }
        return $message;
    }

    public static function keyToHex(string $key): string
    {
        self::validateKey($key);
        return sodium_bin2hex($key);
    }

    public static function keyFromHex(string $hex): string
    {
        try {
            $key = sodium_hex2bin($hex);
        } catch (\SodiumException $e) {
            throw new \InvalidArgumentException('Invalid hexadecimal key.', 0, $e);
        }
        self::validateKey($key);
        return $key;
    }

    private static function validateKey(string $key): void
    {
        if (strlen($key) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new \InvalidArgumentException('Expected a 32-byte binary key.');
        }
    }
}
