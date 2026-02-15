<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\Bech32;
use Nova\Bitcoin\Bolt12\Exception\DecodeException;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BOLT 12 bech32 (no checksum) encoding/decoding.
 */
final class Bech32Test extends TestCase
{
    public function testEncodeAndDecode(): void
    {
        $data = [1, 2, 3, 4, 5, 6, 7, 8];
        $encoded = Bech32::encode('lno', $data);

        self::assertStringStartsWith('lno1', $encoded);

        $decoded = Bech32::decode($encoded);
        self::assertSame('lno', $decoded['hrp']);
        self::assertSame($data, $decoded['data']);
    }

    public function testPlusConcatenation(): void
    {
        $data = [1, 2, 3, 4];
        $encoded = Bech32::encode('lno', $data);

        // Split with +
        $mid = intdiv(strlen($encoded), 2);
        $withPlus = substr($encoded, 0, $mid) . '+' . substr($encoded, $mid);

        $decoded = Bech32::decode($withPlus);
        self::assertSame('lno', $decoded['hrp']);
        self::assertSame($data, $decoded['data']);
    }

    public function testPlusWithWhitespace(): void
    {
        $data = [1, 2, 3, 4];
        $encoded = Bech32::encode('lno', $data);

        $mid = intdiv(strlen($encoded), 2);
        $withPlusWs = substr($encoded, 0, $mid) . "+\n  " . substr($encoded, $mid);

        $decoded = Bech32::decode($withPlusWs);
        self::assertSame('lno', $decoded['hrp']);
        self::assertSame($data, $decoded['data']);
    }

    public function testRejectMixedCase(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Mixed case');

        Bech32::decode('Lno1pq');
    }

    public function testHandleUppercase(): void
    {
        $data = [1, 2, 3, 4];
        $encoded = strtoupper(Bech32::encode('lno', $data));

        $decoded = Bech32::decode($encoded);
        self::assertSame('lno', $decoded['hrp']);
        self::assertSame($data, $decoded['data']);
    }

    public function testRejectMissingSeparator(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('missing separator');

        Bech32::decode('lnopqrs');
    }

    public function testRejectEmptyData(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('empty data');

        Bech32::decode('lno1');
    }

    public function testRejectInvalidCharacter(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Invalid character');

        Bech32::decode('lno1bbb');
    }

    public function testConvertBitsFiveToEight(): void
    {
        $fiveBit = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        $eightBit = Bech32::convertBits($fiveBit, 5, 8, true);

        // Round-trip
        $backToFive = Bech32::convertBits($eightBit, 8, 5, true);
        $stripped = Bech32::convertBits($backToFive, 5, 8, false);
        self::assertSame($eightBit, $stripped);
    }

    public function testConvertBitsRoundTrip(): void
    {
        $original = [0xDE, 0xAD, 0xBE, 0xEF];
        $fiveBit = Bech32::convertBits($original, 8, 5, true);
        $eightBit = Bech32::convertBits($fiveBit, 5, 8, false);

        self::assertSame($original, $eightBit);
    }

    public function testAllHrpPrefixes(): void
    {
        foreach (['lno', 'lnr', 'lni'] as $hrp) {
            $data = [10, 20, 30];
            $encoded = Bech32::encode($hrp, $data);
            self::assertStringStartsWith($hrp . '1', $encoded);

            $decoded = Bech32::decode($encoded);
            self::assertSame($hrp, $decoded['hrp']);
            self::assertSame($data, $decoded['data']);
        }
    }

    public function testEmptyFiveBitArray(): void
    {
        $result = Bech32::convertBits([], 5, 8, false);
        self::assertSame([], $result);
    }
}
