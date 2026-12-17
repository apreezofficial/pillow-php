<?php
declare(strict_types=1);

namespace Pillow;

final class Steganography
{
    private const MAGIC = 'PLW1';
    private const HEADER_BYTES = 8;
    private const MIN_PAYLOAD_BYTES = 40;

    private function __construct(private \GdImage $image) {}

    public static function open(string $path): self
    {
        if (!is_file($path) || !is_readable($path)) {
            throw new \RuntimeException('Unable to open PNG.');
        }
        $image = @imagecreatefrompng($path);
        if ($image === false) {
            throw new \RuntimeException('Unable to open PNG.');
        }
        return self::fromGdImage($image);
    }

    public static function fromString(string $png): self
    {
        if (!str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
            throw new \RuntimeException('Unable to open PNG.');
        }
        $image = @imagecreatefromstring($png);
        if ($image === false) {
            throw new \RuntimeException('Unable to open PNG.');
        }
        return self::fromGdImage($image);
    }

    public function width(): int
    {
        return imagesx($this->image);
    }

    public function height(): int
    {
        return imagesy($this->image);
    }

    public function capacity(): int
    {
        return max(0, $this->byteCapacity() - self::HEADER_BYTES - self::MIN_PAYLOAD_BYTES);
    }

    public function hasPayload(): bool
    {
        return $this->inspectPayload()[0] !== null;
    }

    public function encrypt(string $message, string $key): self
    {
        $payload = Crypto::encrypt($message, $key);
        $frame = self::MAGIC . pack('N', strlen($payload)) . $payload;
        if (strlen($frame) > $this->byteCapacity()) {
            throw new \LengthException('Payload exceeds image capacity.');
        }
        for ($i = 0, $n = strlen($frame) * 8; $i < $n; $i++) {
            $this->writeBit($i, (ord($frame[intdiv($i, 8)]) >> (7 - $i % 8)) & 1);
        }
        return $this;
    }

    public function decrypt(string $key): string
    {
        [$length, $error] = $this->inspectPayload();
        if ($length === null) {
            throw new \RuntimeException($error ?? 'Invalid payload.');
        }
        return Crypto::decrypt($this->readBytes(self::HEADER_BYTES, $length), $key);
    }

    public function save(string $path): void
    {
        if (!@imagepng($this->image, $path)) {
            throw new \RuntimeException('Unable to save PNG.');
        }
    }

    public function toString(): string
    {
        ob_start();
        try {
            $ok = @imagepng($this->image);
            $data = ob_get_contents();
        } finally {
            ob_end_clean();
        }
        if (!$ok || !is_string($data) || $data === '') {
            throw new \RuntimeException('Unable to encode PNG.');
        }
        return $data;
    }

    private static function fromGdImage(\GdImage $image): self
    {
        if (!imageistruecolor($image) && !imagepalettetotruecolor($image)) {
            throw new \RuntimeException('Unable to convert PNG to true color.');
        }
        imagealphablending($image, false);
        imagesavealpha($image, true);
        return new self($image);
    }

    /** @return array{0: ?int, 1: ?string} */
    private function inspectPayload(): array
    {
        if ($this->byteCapacity() < self::HEADER_BYTES + self::MIN_PAYLOAD_BYTES) {
            return [null, 'Image is too small.'];
        }
        $header = $this->readBytes(0, self::HEADER_BYTES);
        if (substr($header, 0, 4) !== self::MAGIC) {
            return [null, 'No supported payload found.'];
        }
        $length = unpack('Nlength', substr($header, 4))['length'];
        if ($length < self::MIN_PAYLOAD_BYTES || $length > $this->byteCapacity() - self::HEADER_BYTES) {
            return [null, 'Invalid payload length.'];
        }
        return [$length, null];
    }

    private function byteCapacity(): int
    {
        return intdiv($this->width() * $this->height() * 3, 8);
    }

    private function position(int $index): array
    {
        $pixel = intdiv($index, 3);
        $width = $this->width();
        return [$pixel % $width, intdiv($pixel, $width), 16 - 8 * ($index % 3)];
    }

    private function writeBit(int $index, int $bit): void
    {
        [$x, $y, $shift] = $this->position($index);
        $color = imagecolorat($this->image, $x, $y);
        imagesetpixel($this->image, $x, $y, ($color & ~(1 << $shift)) | ($bit << $shift));
    }

    private function readBytes(int $offset, int $length): string
    {
        $result = '';
        for ($i = 0; $i < $length; $i++) {
            $byte = 0;
            for ($j = 0; $j < 8; $j++) {
                [$x, $y, $shift] = $this->position(($offset + $i) * 8 + $j);
                $byte = ($byte << 1) | ((imagecolorat($this->image, $x, $y) >> $shift) & 1);
            }
            $result .= chr($byte);
        }
        return $result;
    }
}
