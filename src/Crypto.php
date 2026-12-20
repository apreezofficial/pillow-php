<?php
declare(strict_types=1);

namespace Pillow;

final class Crypto
{
    private const AAD = 'pillow-php:v1';

    public static function generateKey(): string
    {
        return sodium_crypto_aead_xchacha20poly1305_ietf_keygen();
    }

    public static function encrypt(string $message, string $key): string
    {
        self::validateKey($key);
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $message, self::AAD, $nonce, $key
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
            substr($payload, $n), self::AAD, substr($payload, 0, $n), $key
        );
        if ($message === false) {
            throw new \RuntimeException('Authentication failed.');
        }
        return $message;
    }

    public static function encryptWithPassword(string $message, string $password): string
    {
        if ($password === '') {
            throw new \InvalidArgumentException('Password cannot be empty.');
        }
        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $key = self::deriveKey($password, $salt);
        try {
            return $salt . self::encrypt($message, $key);
        } finally {
            sodium_memzero($key);
        }
    }

    public static function decryptWithPassword(string $payload, string $password): string
    {
        if ($password === '') {
            throw new \InvalidArgumentException('Password cannot be empty.');
        }
        $saltBytes = SODIUM_CRYPTO_PWHASH_SALTBYTES;
        $minBytes = $saltBytes + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;
        if (strlen($payload) < $minBytes) {
            throw new \RuntimeException('Invalid encrypted payload.');
        }
        $salt = substr($payload, 0, $saltBytes);
        $key = self::deriveKey($password, $salt);
        try {
            return self::decrypt(substr($payload, $saltBytes), $key);
        } finally {
            sodium_memzero($key);
        }
    }

    public static function deriveKey(string $password, string $salt): string
    {
        if ($password === '') {
            throw new \InvalidArgumentException('Password cannot be empty.');
        }
        if (strlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
            throw new \InvalidArgumentException('Expected a ' . SODIUM_CRYPTO_PWHASH_SALTBYTES . '-byte binary salt.');
        }
        return sodium_crypto_pwhash(
            SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES,
            $password,
            $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
        );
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
