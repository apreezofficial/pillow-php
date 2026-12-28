# pillow-php

[![Tests](https://github.com/apreezofficial/pillow-php/actions/workflows/tests.yml/badge.svg)](https://github.com/apreezofficial/pillow-php/actions/workflows/tests.yml)
[![Latest Stable Version](https://poser.pugx.org/apreezofficial/pillow-php/v)](https://packagist.org/packages/apreezofficial/pillow-php)
[![PHP Version](https://img.shields.io/badge/php-%3E%3D8.2-777BB4.svg)](https://www.php.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Authenticated encryption (XChaCha20-Poly1305 + Argon2id) and pixel-level image steganography for PHP.

## Requirements

- PHP 8.2+
- `ext-gd`
- `ext-sodium`
- `ext-exif` *(optional — automatically normalizes JPEG EXIF orientation)*

## Installation

```sh
composer require apreezofficial/pillow-php
```

For local development, clone this repository and run `composer install`.

## Usage

### With a 32-byte key

```php
require 'vendor/autoload.php';

use Pillow\Crypto;
use Pillow\Steganography;

$key = Crypto::generateKey();
Steganography::open('photo.jpg') // PNG, JPEG, WebP, or GIF
    ->fitCapacity(512)          // optional: upscale if needed before embedding
    ->encrypt('Hello, world!', $key)
    ->save('encoded.png');      // always saved as lossless PNG

echo Steganography::open('encoded.png')->decrypt($key);
```

### With a password (Argon2id)

```php
Steganography::open('photo.jpg')
    ->encryptWithPassword('Hello, world!', 'correct horse battery staple')
    ->save('encoded.png');

echo Steganography::open('encoded.png')
    ->decryptWithPassword('correct horse battery staple');
```

Password mode stores an extra 16-byte salt, so check its space with `capacity(withPassword: true)` and `fitCapacity($bytes, withPassword: true)`.

### In-memory images and hex keys

```php
$hexKey = Crypto::keyToHex($key);
$restoredKey = Crypto::keyFromHex($hexKey);

$encodedBytes = Steganography::fromString($imageBytes)
    ->encrypt('Hello, world!', $restoredKey)
    ->toString();

$carrier = Steganography::fromString($encodedBytes);
if ($carrier->hasPayload()) {
    echo $carrier->decrypt($restoredKey);
}
```

Keep keys and passwords private and exchange them separately using a secure channel. Do not commit keys to source control.

## API Overview

- `Pillow\Crypto`
  - `generateKey(): string` — generates a 32-byte random key
  - `keyToHex(string $key): string` / `keyFromHex(string $hex): string`
  - `encrypt(string $message, string $key): string` / `decrypt(string $payload, string $key): string`
  - `encryptWithPassword(string $message, string $password): string` / `decryptWithPassword(string $payload, string $password): string`
  - `deriveKey(string $password, string $salt): string`
- `Pillow\Steganography`
  - `open(string $path): self` / `fromString(string $data): self`
  - `width(): int`, `height(): int`, `capacity(bool $withPassword = false): int`, `hasPayload(): bool`
  - `resize(int $width, int $height): self`, `fitCapacity(int $bytes, bool $withPassword = false): self`
  - `encrypt(string $message, string $key): self` / `decrypt(string $key): string`
  - `encryptWithPassword(string $message, string $password): self` / `decryptWithPassword(string $password): string`
  - `save(string $path): void`, `toString(): string`

## Tests

```sh
composer install
composer test
```

## Security and limitations

- XChaCha20-Poly1305 provides authenticated encryption with random nonces; password mode uses Argon2id (`sodium_crypto_pwhash`) with random 16-byte salts.
- Sequential RGB least-significant-bit embedding is detectable; this is not an anonymity or undetectability guarantee.
- Any GD-supported image (PNG, JPEG, WebP, GIF) can be used as an *input* carrier, and `resize($width, $height)` / `fitCapacity($bytes)` can adjust dimensions *before* embedding.
- Encoded output is always lossless PNG. Resizing, recompression or conversion *after* embedding will destroy payloads.
- The frame header and payload length are visible to an observer inspecting the pixel data.
- This experimental library has not been independently audited. Do not rely on it for high-risk communications.
- Use only images and data you are authorized to process.

## License

MIT. See [LICENSE](LICENSE).
