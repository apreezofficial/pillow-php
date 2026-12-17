<?php
declare(strict_types=1);

namespace Pillow;

final class Steganography
{
    private function __construct(private \GdImage $image) {}

    public static function open(string $path): self
    {
        $image = imagecreatefrompng($path);
        if ($image === false) {
            throw new \RuntimeException('Unable to open PNG.');
        }
        if (!imageistruecolor($image) && !imagepalettetotruecolor($image)) {
            throw new \RuntimeException('Unable to convert PNG to true color.');
        }
        imagealphablending($image, false);
        imagesavealpha($image, true);
        return new self($image);
    }

    public function capacity(): int
    {
        return max(0, intdiv(imagesx($this->image) * imagesy($this->image) * 3, 8) - 8 - 40);
    }

    public function encrypt(string $message, string $key): self
    {
        $payload = Crypto::encrypt($message, $key);
        $frame = 'PLW1' . pack('N', strlen($payload)) . $payload;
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
        if ($this->byteCapacity() < 48) {
            throw new \RuntimeException('Image is too small.');
        }
        $header = $this->readBytes(0, 8);
        if (substr($header, 0, 4) !== 'PLW1') {
            throw new \RuntimeException('No supported payload found.');
        }
        $length = unpack('Nlength', substr($header, 4))['length'];
        if ($length < 40 || $length > $this->byteCapacity() - 8) {
            throw new \RuntimeException('Invalid payload length.');
        }
        return Crypto::decrypt($this->readBytes(8, $length), $key);
    }

    public function save(string $path): void
    {
        if (!imagepng($this->image, $path)) {
            throw new \RuntimeException('Unable to save PNG.');
        }
    }

    private function byteCapacity(): int
    {
        return intdiv(imagesx($this->image) * imagesy($this->image) * 3, 8);
    }

    private function position(int $index): array
    {
        $pixel = intdiv($index, 3);
        $width = imagesx($this->image);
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
