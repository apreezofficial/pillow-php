# pillow-php

Authenticated encryption and pixel-level PNG steganography for PHP.

## Requirements

PHP 8.2+, GD, Sodium and Composer.

## Development installation

Clone this repository and run `composer install`.

## Usage

```php
require 'vendor/autoload.php';

use Pillow\Crypto;
use Pillow\Steganography;

$key = Crypto::generateKey();
Steganography::open('original.png')
    ->encrypt('Hello, world!', $key)
    ->save('encoded.png');

echo Steganography::open('encoded.png')->decrypt($key);
```

### In-memory PNGs and key serialization

```php
$hexKey = Crypto::keyToHex($key);
$restoredKey = Crypto::keyFromHex($hexKey);

$encodedBytes = Steganography::fromString($pngBytes)
    ->encrypt('Hello, world!', $restoredKey)
    ->toString();

$carrier = Steganography::fromString($encodedBytes);
if ($carrier->hasPayload()) {
    echo $carrier->decrypt($restoredKey);
}
```

Keep the 32-byte binary key private and exchange it separately using a secure channel. Do not commit keys to source control.

Use `Steganography::open($path)->capacity()` to obtain the maximum plaintext size in bytes for a suitable carrier.

## Tests

```sh
composer install
composer test
```

## Security and limitations

- XChaCha20-Poly1305 provides authenticated encryption with random nonces.
- Sequential RGB least-significant-bit embedding is detectable; this is not an anonymity or undetectability guarantee.
- Only lossless PNG carriers are supported. Resizing, recompression or conversion can destroy payloads.
- The frame header and payload length are visible to an observer inspecting the pixel data.
- This experimental library has not been independently audited. Do not rely on it for high-risk communications.
- Use only images and data you are authorized to process.

## License

MIT. See [LICENSE](LICENSE).
