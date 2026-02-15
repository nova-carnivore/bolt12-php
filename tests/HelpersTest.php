<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\Exception\DecodeException;
use Nova\Bitcoin\Bolt12\Helpers;
use PHPUnit\Framework\TestCase;

/**
 * Tests for helper utility functions.
 */
final class HelpersTest extends TestCase
{
    public function testHexToBytesAndBack(): void
    {
        $hex = 'deadbeef';
        $bytes = Helpers::hexToBytes($hex);
        self::assertSame([0xDE, 0xAD, 0xBE, 0xEF], $bytes);
        self::assertSame($hex, Helpers::bytesToHex($bytes));
    }

    public function testHexToBytesOddLength(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Hex string must have even length');

        Helpers::hexToBytes('abc');
    }

    public function testHexToBytesEmpty(): void
    {
        self::assertSame([], Helpers::hexToBytes(''));
        self::assertSame('', Helpers::bytesToHex([]));
    }

    public function testStringToBytes(): void
    {
        $bytes = Helpers::stringToBytes('hello');
        self::assertSame([0x68, 0x65, 0x6C, 0x6C, 0x6F], $bytes);
    }

    public function testBytesToString(): void
    {
        $str = Helpers::bytesToString([0x68, 0x65, 0x6C, 0x6C, 0x6F]);
        self::assertSame('hello', $str);
    }

    public function testStringToBytesRoundTrip(): void
    {
        $original = 'Hello, World! ☕';
        $bytes = Helpers::stringToBytes($original);
        $back = Helpers::bytesToString($bytes);
        self::assertSame($original, $back);
    }

    public function testBytesToInt(): void
    {
        self::assertSame(256, Helpers::bytesToInt([0x01, 0x00]));
        self::assertSame(0, Helpers::bytesToInt([]));
        self::assertSame(255, Helpers::bytesToInt([0xFF]));
        self::assertSame(65535, Helpers::bytesToInt([0xFF, 0xFF]));
    }

    public function testIntToBytes(): void
    {
        self::assertSame([0x01, 0x00], Helpers::intToBytes(256, 2));
        self::assertSame([0x00, 0x00, 0x01, 0x00], Helpers::intToBytes(256, 4));
        self::assertSame([0x00], Helpers::intToBytes(0, 1));
    }

    public function testBytesToGmp(): void
    {
        $gmp = Helpers::bytesToGmp([0x01, 0x00]);
        self::assertSame(256, gmp_intval($gmp));

        $gmpEmpty = Helpers::bytesToGmp([]);
        self::assertSame(0, gmp_intval($gmpEmpty));
    }

    public function testGmpToBytes(): void
    {
        $bytes = Helpers::gmpToBytes(gmp_init(256), 4);
        self::assertSame([0x00, 0x00, 0x01, 0x00], $bytes);
    }

    public function testConcatBytes(): void
    {
        $result = Helpers::concatBytes([1, 2], [3, 4], [5]);
        self::assertSame([1, 2, 3, 4, 5], $result);
    }

    public function testConcatBytesEmpty(): void
    {
        $result = Helpers::concatBytes([], [], []);
        self::assertSame([], $result);
    }

    public function testBytesToBinaryAndBack(): void
    {
        $bytes = [0xDE, 0xAD, 0xBE, 0xEF];
        $binary = Helpers::bytesToBinary($bytes);
        self::assertSame(4, strlen($binary));

        $back = Helpers::binaryToBytes($binary);
        self::assertSame($bytes, $back);
    }

    public function testTu64EncodingEdgeCases(): void
    {
        // 0 → empty
        self::assertSame([], Helpers::encodeTu64(gmp_init(0)));
        self::assertSame(0, gmp_intval(Helpers::decodeTu64([])));

        // 1 → [0x01]
        self::assertSame([0x01], Helpers::encodeTu64(gmp_init(1)));
        self::assertSame(1, gmp_intval(Helpers::decodeTu64([0x01])));

        // 255 → [0xFF]
        self::assertSame([0xFF], Helpers::encodeTu64(gmp_init(255)));

        // 256 → [0x01, 0x00]
        self::assertSame([0x01, 0x00], Helpers::encodeTu64(gmp_init(256)));

        // Large value
        $large = gmp_init('1000000000000');
        $encoded = Helpers::encodeTu64($large);
        $decoded = Helpers::decodeTu64($encoded);
        self::assertSame(0, gmp_cmp($large, $decoded));
    }
}
