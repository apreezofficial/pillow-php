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
            throw new \RuntimeException('Unable to open image.');
        }
        $data = @file_get_contents($path);
        if ($data === false || $data === '') {
            throw new \RuntimeException('Unable to open image.');
        }
        return self::fromString($data);
    }

    public static function fromString(string $data): self
    {
        if ($data === '') {
            throw new \RuntimeException('Unable to open image.');
        }
        $image = @imagecreatefromstring($data);
        if ($image === false) {
            throw new \RuntimeException('Unable to open image.');
        }
        $image = self::normalizeOrientation($image, $data);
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

    /** Largest message in bytes. Password mode also stores a salt, so it holds slightly less. */
    public function capacity(bool $withPassword = false): int
    {
        return max(0, $this->byteCapacity() - self::overhead($withPassword));
    }

    private static function overhead(bool $withPassword): int
    {
        return self::HEADER_BYTES + self::MIN_PAYLOAD_BYTES + ($withPassword ? SODIUM_CRYPTO_PWHASH_SALTBYTES : 0);
    }

    public function resize(int $width, int $height): self
    {
        if ($width < 1 || $height < 1) {
            throw new \InvalidArgumentException('Width and height must be positive.');
        }
        $dst = imagecreatetruecolor($width, $height);
        if ($dst === false) {
            throw new \RuntimeException('Unable to resize image.');
        }
        imagealphablending($dst, false);
        imagesavealpha($dst, true);
        $transparent = imagecolorallocatealpha($dst, 0, 0, 0, 127);
        if ($transparent !== false) {
            imagefill($dst, 0, 0, $transparent);
        }
        imagecopyresampled(
            $dst,
            $this->image,
            0,
            0,
            0,
            0,
            $width,
            $height,
            $this->width(),
            $this->height()
        );
        $this->image = $dst;
        return $this;
    }

    public function fitCapacity(int $bytes, bool $withPassword = false): self
    {
        if ($bytes < 0) {
            throw new \InvalidArgumentException('Capacity must be non-negative.');
        }
        if ($this->capacity($withPassword) >= $bytes) {
            return $this;
        }
        $requiredPixels = (int) ceil((($bytes + self::overhead($withPassword)) * 8) / 3);
        $currentWidth = $this->width();
        $currentHeight = $this->height();
        $scale = sqrt($requiredPixels / ($currentWidth * $currentHeight));
        $newWidth = max(1, (int) ceil($currentWidth * $scale));
        $newHeight = max(1, (int) ceil($currentHeight * $scale));

        while (intdiv($newWidth * $newHeight * 3, 8) - self::overhead($withPassword) < $bytes) {
            if ($newWidth <= $newHeight) {
                $newWidth++;
            } else {
                $newHeight++;
            }
        }

        return $this->resize($newWidth, $newHeight);
    }

    public function hasPayload(): bool
    {
        return $this->inspectPayload()[0] !== null;
    }

    public function encrypt(string $message, string $key): self
    {
        return $this->embedPayload(Crypto::encrypt($message, $key));
    }

    public function encryptWithPassword(string $message, string $password): self
    {
        return $this->embedPayload(Crypto::encryptWithPassword($message, $password));
    }

    public function decrypt(string $key): string
    {
        return Crypto::decrypt($this->extractPayload(), $key);
    }

    public function decryptWithPassword(string $password): string
    {
        return Crypto::decryptWithPassword($this->extractPayload(), $password);
    }

    private function embedPayload(string $payload): self
    {
        $frame = self::MAGIC . pack('N', strlen($payload)) . $payload;
        if (strlen($frame) > $this->byteCapacity()) {
            throw new \LengthException('Payload exceeds image capacity.');
        }
        // Eight pixels hold exactly three bytes; the last one or two bytes are written bit by bit.
        $image = $this->image;
        $width = $this->width();
        $length = strlen($frame);
        $x = $y = 0;
        for ($i = 0, $full = $length - $length % 3; $i < $full; $i += 3) {
            $bits = (ord($frame[$i]) << 16) | (ord($frame[$i + 1]) << 8) | ord($frame[$i + 2]);
            for ($shift = 21; $shift >= 0; $shift -= 3) {
                $b = $bits >> $shift;
                $color = (imagecolorat($image, $x, $y) & ~0x010101) | (($b & 4) << 14) | (($b & 2) << 7) | ($b & 1);
                imagesetpixel($image, $x, $y, $color);
                if (++$x === $width) {
                    $x = 0;
                    $y++;
                }
            }
        }
        for ($i = $full * 8, $n = $length * 8; $i < $n; $i++) {
            $this->writeBit($i, (ord($frame[intdiv($i, 8)]) >> (7 - $i % 8)) & 1);
        }
        return $this;
    }

    private function extractPayload(): string
    {
        [$length, $error] = $this->inspectPayload();
        if ($length === null) {
            throw new \RuntimeException($error ?? 'Invalid payload.');
        }
        return substr($this->readBytes(self::HEADER_BYTES + $length), self::HEADER_BYTES);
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
            throw new \RuntimeException('Unable to convert image to true color.');
        }
        imagealphablending($image, false);
        imagesavealpha($image, true);
        return new self($image);
    }

    private static function normalizeOrientation(\GdImage $image, string $data): \GdImage
    {
        if (!function_exists('exif_read_data') || !str_starts_with($data, "\xFF\xD8\xFF")) {
            return $image;
        }
        $stream = fopen('php://memory', 'r+b');
        if ($stream === false) {
            return $image;
        }
        try {
            fwrite($stream, $data);
            rewind($stream);
            $exif = @exif_read_data($stream);
        } finally {
            fclose($stream);
        }
        $orientation = is_array($exif) ? (int) ($exif['Orientation'] ?? 1) : 1;

        return match ($orientation) {
            2 => self::flipImage($image, IMG_FLIP_HORIZONTAL),
            3 => self::rotateImage($image, 180),
            4 => self::flipImage($image, IMG_FLIP_VERTICAL),
            5 => self::rotateImage(self::flipImage($image, IMG_FLIP_HORIZONTAL), 90),
            6 => self::rotateImage($image, -90),
            7 => self::rotateImage(self::flipImage($image, IMG_FLIP_HORIZONTAL), -90),
            8 => self::rotateImage($image, 90),
            default => $image,
        };
    }

    private static function flipImage(\GdImage $image, int $mode): \GdImage
    {
        imageflip($image, $mode);
        return $image;
    }

    private static function rotateImage(\GdImage $image, int $degrees): \GdImage
    {
        $rotated = @imagerotate($image, $degrees, 0);
        return $rotated instanceof \GdImage ? $rotated : $image;
    }

    /** @return array{0: ?int, 1: ?string} */
    private function inspectPayload(): array
    {
        if ($this->byteCapacity() < self::HEADER_BYTES + self::MIN_PAYLOAD_BYTES) {
            return [null, 'Image is too small.'];
        }
        $header = $this->readBytes(self::HEADER_BYTES);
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

    /** Reads from the first pixel. Eight pixels hold exactly three bytes. */
    private function readBytes(int $length): string
    {
        $image = $this->image;
        $width = $this->width();
        $x = $y = 0;
        $result = '';
        for ($i = 0, $full = $length - $length % 3; $i < $full; $i += 3) {
            $bits = 0;
            for ($p = 0; $p < 8; $p++) {
                $color = imagecolorat($image, $x, $y);
                $bits = ($bits << 3) | (($color >> 14) & 4) | (($color >> 7) & 2) | ($color & 1);
                if (++$x === $width) {
                    $x = 0;
                    $y++;
                }
            }
            $result .= chr($bits >> 16) . chr(($bits >> 8) & 255) . chr($bits & 255);
        }
        for (; $i < $length; $i++) {
            $byte = 0;
            for ($j = 0; $j < 8; $j++) {
                [$px, $py, $shift] = $this->position($i * 8 + $j);
                $byte = ($byte << 1) | ((imagecolorat($image, $px, $py) >> $shift) & 1);
            }
            $result .= chr($byte);
        }
        return $result;
    }
}
