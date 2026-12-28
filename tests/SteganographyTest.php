<?php
declare(strict_types=1);

namespace Pillow\Tests;

use PHPUnit\Framework\TestCase;
use Pillow\Crypto;
use Pillow\Steganography;

final class SteganographyTest extends TestCase
{
    private string $tempDir;

    protected function setUp(): void
    {
        $this->tempDir = sys_get_temp_dir() . '/pillow-php-' . bin2hex(random_bytes(6));
        mkdir($this->tempDir, 0777, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tempDir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->tempDir);
    }

    private function createTrueColorPng(int $width, int $height, int $alpha = 0): string
    {
        $path = $this->tempDir . '/carrier-' . $width . 'x' . $height . '-' . $alpha . '.png';
        $image = imagecreatetruecolor($width, $height);
        imagealphablending($image, false);
        imagesavealpha($image, true);
        $color = imagecolorallocatealpha($image, 100, 150, 200, $alpha);
        imagefill($image, 0, 0, $color);
        imagepng($image, $path);
        return $path;
    }

    public function testFileRoundTripAtBoundaries(): void
    {
        $key = Crypto::generateKey();
        $input = $this->createTrueColorPng(64, 64);
        $output = $this->tempDir . '/encoded.png';

        $carrier = Steganography::open($input);
        $this->assertSame(64, $carrier->width());
        $this->assertSame(64, $carrier->height());
        $this->assertFalse($carrier->hasPayload());

        $messages = [
            '',
            "Hello, world!\x00" . random_bytes(32),
            str_repeat('x', $carrier->capacity()),
        ];

        foreach ($messages as $message) {
            Steganography::open($input)->encrypt($message, $key)->save($output);
            $decoded = Steganography::open($output);
            $this->assertTrue($decoded->hasPayload());
            $this->assertSame($message, $decoded->decrypt($key));
        }
    }

    public function testInMemoryRoundTrip(): void
    {
        $key = Crypto::generateKey();
        $input = $this->createTrueColorPng(32, 32);
        $rawPng = file_get_contents($input);
        $this->assertIsString($rawPng);

        $encodedPng = Steganography::fromString($rawPng)
            ->encrypt('in-memory payload', $key)
            ->toString();

        $decoded = Steganography::fromString($encodedPng);
        $this->assertTrue($decoded->hasPayload());
        $this->assertSame('in-memory payload', $decoded->decrypt($key));
    }

    public function testPalettePngIsConvertedAndSupported(): void
    {
        $key = Crypto::generateKey();
        $path = $this->tempDir . '/palette.png';
        $image = imagecreate(48, 48);
        $bg = imagecolorallocate($image, 40, 80, 120);
        imagefill($image, 0, 0, $bg);
        imagepng($image, $path);

        $encoded = $this->tempDir . '/palette-out.png';
        Steganography::open($path)->encrypt('palette carrier', $key)->save($encoded);

        $this->assertSame('palette carrier', Steganography::open($encoded)->decrypt($key));
    }

    public function testAlphaChannelIsPreserved(): void
    {
        $key = Crypto::generateKey();
        $input = $this->createTrueColorPng(32, 32, 60);
        $output = $this->tempDir . '/alpha-out.png';

        Steganography::open($input)->encrypt('alpha test', $key)->save($output);

        $reopened = imagecreatefrompng($output);
        $this->assertNotFalse($reopened);
        $pixel = imagecolorat($reopened, 0, 0);
        $alpha = ($pixel >> 24) & 0x7F;
        $this->assertSame(60, $alpha);
        $this->assertSame('alpha test', Steganography::open($output)->decrypt($key));
    }

    public function testCapacityExceededThrowsLengthException(): void
    {
        $key = Crypto::generateKey();
        $carrier = Steganography::open($this->createTrueColorPng(32, 32));

        $this->expectException(\LengthException::class);
        $this->expectExceptionMessage('Payload exceeds image capacity.');
        $carrier->encrypt(str_repeat('a', $carrier->capacity() + 1), $key);
    }

    public function testSmallImageReportsZeroCapacityAndRejectsDecrypt(): void
    {
        $key = Crypto::generateKey();
        $carrier = Steganography::open($this->createTrueColorPng(4, 4));

        $this->assertSame(0, $carrier->capacity());
        $this->assertFalse($carrier->hasPayload());

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Image is too small.');
        $carrier->decrypt($key);
    }

    public function testOpeningMissingFileThrowsRuntimeExceptionWithoutWarnings(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to open image.');
        Steganography::open($this->tempDir . '/does-not-exist.png');
    }

    public function testOpeningCorruptFileThrowsRuntimeExceptionWithoutWarnings(): void
    {
        $corrupt = $this->tempDir . '/corrupt.png';
        file_put_contents($corrupt, 'not an image file');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to open image.');
        Steganography::open($corrupt);
    }

    public function testFromStringRejectsEmptyOrInvalidImage(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to open image.');
        Steganography::fromString('not-an-image');
    }

    public function testJpegAndGifCarriersOutputLosslessPng(): void
    {
        $key = Crypto::generateKey();
        $jpegPath = $this->tempDir . '/carrier.jpg';
        $gifPath = $this->tempDir . '/carrier.gif';

        $img = imagecreatetruecolor(64, 64);
        imagefill($img, 0, 0, imagecolorallocate($img, 180, 90, 45));
        imagejpeg($img, $jpegPath, 90);
        imagegif($img, $gifPath);

        foreach ([$jpegPath, $gifPath] as $carrierPath) {
            $outPng = $carrierPath . '.out.png';
            Steganography::open($carrierPath)->encrypt('hidden in ' . basename($carrierPath), $key)->save($outPng);

            $this->assertStringStartsWith("\x89PNG\r\n\x1a\n", (string) file_get_contents($outPng));
            $this->assertSame('hidden in ' . basename($carrierPath), Steganography::open($outPng)->decrypt($key));
        }

        if (function_exists('imagewebp')) {
            $webpPath = $this->tempDir . '/carrier.webp';
            imagewebp($img, $webpPath, 90);
            $encoded = Steganography::fromString((string) file_get_contents($webpPath))
                ->encrypt('hidden in webp', $key)
                ->toString();
            $this->assertStringStartsWith("\x89PNG\r\n\x1a\n", $encoded);
            $this->assertSame('hidden in webp', Steganography::fromString($encoded)->decrypt($key));
        }
    }

    public function testResizeBeforeEncryptAndAlphaPreservation(): void
    {
        $key = Crypto::generateKey();
        $input = $this->createTrueColorPng(16, 16, 50);

        $carrier = Steganography::open($input)->resize(64, 48);
        $this->assertSame(64, $carrier->width());
        $this->assertSame(48, $carrier->height());

        $encoded = $carrier->encrypt('resized carrier payload', $key)->toString();
        $decoded = Steganography::fromString($encoded);
        $this->assertSame('resized carrier payload', $decoded->decrypt($key));

        $reopened = imagecreatefromstring($encoded);
        $this->assertNotFalse($reopened);
        $this->assertSame(50, (imagecolorat($reopened, 0, 0) >> 24) & 0x7F);
    }

    public function testResizeRejectsNonPositiveDimensions(): void
    {
        $carrier = Steganography::open($this->createTrueColorPng(16, 16));

        $this->expectException(\InvalidArgumentException::class);
        $carrier->resize(0, 10);
    }

    public function testFitCapacityUpscalesSmallCarrierAndNoOpsLargeCarrier(): void
    {
        $key = Crypto::generateKey();
        $small = Steganography::open($this->createTrueColorPng(8, 8));
        $this->assertSame(0, $small->capacity());

        $small->fitCapacity(200);
        $this->assertGreaterThanOrEqual(200, $small->capacity());

        $payload = str_repeat('p', 200);
        $encoded = $small->encrypt($payload, $key)->toString();
        $this->assertSame($payload, Steganography::fromString($encoded)->decrypt($key));

        $large = Steganography::open($this->createTrueColorPng(100, 100));
        $origW = $large->width();
        $origH = $large->height();
        $large->fitCapacity(100);
        $this->assertSame($origW, $large->width());
        $this->assertSame($origH, $large->height());
    }

    public function testPasswordCapacityMatchesWhatFits(): void
    {
        $carrier = Steganography::open($this->createTrueColorPng(64, 64));
        $this->assertSame($carrier->capacity() - 16, $carrier->capacity(withPassword: true));

        $message = str_repeat('a', $carrier->capacity(withPassword: true));
        $this->assertSame($message, $carrier->encryptWithPassword($message, 'pw')->decryptWithPassword('pw'));

        $small = Steganography::open($this->createTrueColorPng(5, 5))->fitCapacity(500, withPassword: true);
        $this->assertGreaterThanOrEqual(500, $small->capacity(withPassword: true));

        $this->expectException(\LengthException::class);
        $carrier->encryptWithPassword($message . 'a', 'pw');
    }

    public function testPixelLayoutIsUnchanged(): void
    {
        // Reads the frame one bit at a time (MSB first, R then G then B) for every length remainder.
        foreach ([0, 1, 2, 3] as $extra) {
            $key = Crypto::generateKey();
            $png = Steganography::open($this->createTrueColorPng(37, 41, 60))->encrypt(str_repeat('z', $extra), $key)->toString();
            $image = imagecreatefromstring($png);
            $frame = '';
            for ($i = 0; $i < 48 + $extra; $i++) {
                $byte = 0;
                for ($j = 0; $j < 8; $j++) {
                    $pixel = intdiv($i * 8 + $j, 3);
                    $color = imagecolorat($image, $pixel % 37, intdiv($pixel, 37));
                    $byte = ($byte << 1) | (($color >> (16 - 8 * (($i * 8 + $j) % 3))) & 1);
                }
                $frame .= chr($byte);
            }
            $this->assertSame('PLW1' . pack('N', 40 + $extra), substr($frame, 0, 8));
            $this->assertSame(str_repeat('z', $extra), Crypto::decrypt(substr($frame, 8), $key));
        }
    }

    public function testFitCapacityRejectsNegativeBytes(): void
    {
        $carrier = Steganography::open($this->createTrueColorPng(16, 16));

        $this->expectException(\InvalidArgumentException::class);
        $carrier->fitCapacity(-1);
    }

    public function testJpegExifOrientationIsNormalized(): void
    {
        if (!function_exists('exif_read_data')) {
            $this->markTestSkipped('ext-exif is not available.');
        }

        $img = imagecreatetruecolor(40, 20);
        imagefill($img, 0, 0, imagecolorallocate($img, 10, 20, 30));
        ob_start();
        imagejpeg($img, null, 90);
        $jpeg = (string) ob_get_clean();

        // Build minimal APP1 EXIF segment (little-endian TIFF with Orientation = 6)
        $tiffHeader = "II*\x00\x08\x00\x00\x00";
        $ifdCount = pack('v', 1);
        $orientationTag = pack('vvVV', 0x0112, 3, 1, 6);
        $nextIfd = pack('V', 0);
        $exifPayload = "Exif\x00\x00" . $tiffHeader . $ifdCount . $orientationTag . $nextIfd;
        $app1 = "\xFF\xE1" . pack('n', strlen($exifPayload) + 2) . $exifPayload;

        $jpegWithExif = substr($jpeg, 0, 2) . $app1 . substr($jpeg, 2);

        $key = Crypto::generateKey();
        $carrier = Steganography::fromString($jpegWithExif);
        $this->assertSame(20, $carrier->width());
        $this->assertSame(40, $carrier->height());

        $encoded = $carrier->encrypt('exif test', $key)->toString();
        $this->assertSame('exif test', Steganography::fromString($encoded)->decrypt($key));
    }

    public function testPasswordSteganographyRoundTrip(): void
    {
        $carrier = Steganography::open($this->createTrueColorPng(64, 64));
        $encoded = $carrier->encryptWithPassword('hidden by password', 's3cr3t-p@ss')->toString();

        $decoded = Steganography::fromString($encoded);
        $this->assertTrue($decoded->hasPayload());
        $this->assertSame('hidden by password', $decoded->decryptWithPassword('s3cr3t-p@ss'));
    }

    public function testSaveToUnwritableDirectoryThrowsRuntimeException(): void
    {
        $carrier = Steganography::open($this->createTrueColorPng(32, 32));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to save PNG.');
        $carrier->save($this->tempDir . '/missing-dir/out.png');
    }
}
