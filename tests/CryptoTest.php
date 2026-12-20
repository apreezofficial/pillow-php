<?php
declare(strict_types=1);

namespace Pillow\Tests;

use PHPUnit\Framework\TestCase;
use Pillow\Crypto;

final class CryptoTest extends TestCase
{
    public function testEncryptDecryptRoundTrip(): void
    {
        $key = Crypto::generateKey();
        $message = "Binary\x00data\xff" . random_bytes(64);

        $payload = Crypto::encrypt($message, $key);

        $this->assertSame($message, Crypto::decrypt($payload, $key));
    }

    public function testEmptyMessageRoundTrip(): void
    {
        $key = Crypto::generateKey();
        $payload = Crypto::encrypt('', $key);

        $this->assertSame(40, strlen($payload));
        $this->assertSame('', Crypto::decrypt($payload, $key));
    }

    public function testUniqueNoncesPerEncryption(): void
    {
        $key = Crypto::generateKey();
        $first = Crypto::encrypt('same message', $key);
        $second = Crypto::encrypt('same message', $key);

        $this->assertNotSame($first, $second);
    }

    public function testWrongKeyFailsAuthentication(): void
    {
        $payload = Crypto::encrypt('secret', Crypto::generateKey());

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Authentication failed.');
        Crypto::decrypt($payload, Crypto::generateKey());
    }

    public function testTamperedPayloadFailsAuthentication(): void
    {
        $key = Crypto::generateKey();
        $payload = Crypto::encrypt('secret', $key);
        $payload[30] = chr(ord($payload[30]) ^ 0x01);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Authentication failed.');
        Crypto::decrypt($payload, $key);
    }

    public function testTruncatedPayloadIsRejected(): void
    {
        $key = Crypto::generateKey();

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Invalid encrypted payload.');
        Crypto::decrypt(str_repeat('a', 39), $key);
    }

    public function testShortKeyIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Expected a 32-byte binary key.');
        Crypto::encrypt('test', 'short');
    }

    public function testKeyHexRoundTrip(): void
    {
        $key = Crypto::generateKey();
        $hex = Crypto::keyToHex($key);

        $this->assertSame(64, strlen($hex));
        $this->assertSame($key, Crypto::keyFromHex($hex));
    }

    public function testInvalidHexKeyIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Crypto::keyFromHex('not-valid-hex!');
    }

    public function testWrongLengthHexKeyIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Expected a 32-byte binary key.');
        Crypto::keyFromHex('deadbeef');
    }

    public function testPasswordRoundTripAndWrongPasswordRejection(): void
    {
        $payload = Crypto::encryptWithPassword('secret phrase', 'correct horse battery staple');
        $this->assertSame('secret phrase', Crypto::decryptWithPassword($payload, 'correct horse battery staple'));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Authentication failed.');
        Crypto::decryptWithPassword($payload, 'wrong password');
    }

    public function testEmptyPasswordIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Password cannot be empty.');
        Crypto::encryptWithPassword('secret', '');
    }

    public function testDeriveKeyValidatesSaltLength(): void
    {
        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $derived = Crypto::deriveKey('my-password', $salt);
        $this->assertSame(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, strlen($derived));

        $this->expectException(\InvalidArgumentException::class);
        Crypto::deriveKey('my-password', 'short-salt');
    }
}
