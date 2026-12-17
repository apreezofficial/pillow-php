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
        $this->expectExceptionMessage('Unable to open PNG.');
        Steganography::open($this->tempDir . '/does-not-exist.png');
    }

    public function testOpeningCorruptFileThrowsRuntimeExceptionWithoutWarnings(): void
    {
        $corrupt = $this->tempDir . '/corrupt.png';
        file_put_contents($corrupt, 'not a png file');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to open PNG.');
        Steganography::open($corrupt);
    }

    public function testFromStringRejectsNonPngImage(): void
    {
        $image = imagecreatetruecolor(16, 16);
        ob_start();
        imagejpeg($image);
        $jpeg = ob_get_clean();

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to open PNG.');
        Steganography::fromString((string) $jpeg);
    }

    public function testSaveToUnwritableDirectoryThrowsRuntimeException(): void
    {
        $carrier = Steganography::open($this->createTrueColorPng(32, 32));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unable to save PNG.');
        $carrier->save($this->tempDir . '/missing-dir/out.png');
    }
}
