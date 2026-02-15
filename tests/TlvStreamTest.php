<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\Exception\DecodeException;
use Nova\Bitcoin\Bolt12\Helpers;
use Nova\Bitcoin\Bolt12\TlvEntry;
use Nova\Bitcoin\Bolt12\TlvStream;
use PHPUnit\Framework\TestCase;

/**
 * Tests for TLV stream and BigSize encoding/decoding.
 */
final class TlvStreamTest extends TestCase
{
    public function testEncodeBigSizeOneByte(): void
    {
        self::assertSame([0], TlvStream::encodeBigSize(gmp_init(0)));
        self::assertSame([1], TlvStream::encodeBigSize(gmp_init(1)));
        self::assertSame([0xFC], TlvStream::encodeBigSize(gmp_init(0xFC)));
    }

    public function testEncodeBigSizeTwoByte(): void
    {
        $result = TlvStream::encodeBigSize(gmp_init(0xFD));
        self::assertSame([0xFD, 0x00, 0xFD], $result);

        $result = TlvStream::encodeBigSize(gmp_init(0xFFFF));
        self::assertSame([0xFD, 0xFF, 0xFF], $result);
    }

    public function testEncodeBigSizeFourByte(): void
    {
        $result = TlvStream::encodeBigSize(gmp_init(0x10000));
        self::assertSame([0xFE, 0x00, 0x01, 0x00, 0x00], $result);
    }

    public function testDecodeBigSizeOneByte(): void
    {
        $result = TlvStream::decodeBigSize([42], 0);
        self::assertSame(42, gmp_intval($result['value']));
        self::assertSame(1, $result['offset']);
    }

    public function testDecodeBigSizeTwoByte(): void
    {
        $result = TlvStream::decodeBigSize([0xFD, 0x01, 0x00], 0);
        self::assertSame(256, gmp_intval($result['value']));
        self::assertSame(3, $result['offset']);
    }

    public function testDecodeBigSizeNonMinimal(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('non-minimal');

        TlvStream::decodeBigSize([0xFD, 0x00, 0x10], 0); // 16 could fit in 1 byte
    }

    public function testBigSizeRoundTrip(): void
    {
        $values = [0, 1, 0xFC, 0xFD, 0x100, 0xFFFF, 0x10000, 0xFFFFFF];
        foreach ($values as $val) {
            $encoded = TlvStream::encodeBigSize(gmp_init($val));
            $decoded = TlvStream::decodeBigSize($encoded, 0);
            self::assertSame($val, gmp_intval($decoded['value']), "Round-trip failed for $val");
        }
    }

    public function testEncodeTlvStream(): void
    {
        $entries = [
            TlvEntry::fromInt(10, Helpers::stringToBytes('hello')),
        ];

        $bytes = TlvStream::encode($entries);
        self::assertNotEmpty($bytes);

        // Decode back
        $decoded = TlvStream::decode($bytes);
        self::assertCount(1, $decoded);
        self::assertSame(10, gmp_intval($decoded[0]->type));
        self::assertSame('hello', Helpers::bytesToString($decoded[0]->value));
    }

    public function testTlvStreamRoundTrip(): void
    {
        $entries = [
            TlvEntry::fromInt(0, [0x01, 0x02, 0x03]),
            TlvEntry::fromInt(10, Helpers::stringToBytes('test')),
            TlvEntry::fromInt(22, array_fill(0, 33, 0xFF)),
        ];

        $bytes = TlvStream::encode($entries);
        $decoded = TlvStream::decode($bytes);

        self::assertCount(3, $decoded);
        self::assertSame(0, gmp_intval($decoded[0]->type));
        self::assertSame([0x01, 0x02, 0x03], $decoded[0]->value);
        self::assertSame(10, gmp_intval($decoded[1]->type));
        self::assertSame('test', Helpers::bytesToString($decoded[1]->value));
        self::assertSame(22, gmp_intval($decoded[2]->type));
        self::assertCount(33, $decoded[2]->value);
    }

    public function testDecodeTruncatedValue(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('truncated value');

        // Type 10, length 100, but only 5 bytes of data
        TlvStream::decode([10, 100, 1, 2, 3, 4, 5]);
    }

    public function testSortByType(): void
    {
        $entries = [
            TlvEntry::fromInt(22, []),
            TlvEntry::fromInt(0, []),
            TlvEntry::fromInt(10, []),
        ];

        $sorted = TlvStream::sortByType($entries);
        self::assertSame(0, gmp_intval($sorted[0]->type));
        self::assertSame(10, gmp_intval($sorted[1]->type));
        self::assertSame(22, gmp_intval($sorted[2]->type));
    }

    public function testEmptyTlvStream(): void
    {
        $entries = TlvStream::decode([]);
        self::assertSame([], $entries);
    }

    public function testSerializeEntry(): void
    {
        $entry = TlvEntry::fromInt(10, [0x01, 0x02, 0x03]);
        $bytes = TlvStream::serializeEntry($entry);

        // type=10 (1 byte), length=3 (1 byte), value=01 02 03
        self::assertSame([10, 3, 0x01, 0x02, 0x03], $bytes);
    }

    public function testTu64Encoding(): void
    {
        // Zero encodes as empty
        self::assertSame([], Helpers::encodeTu64(gmp_init(0)));

        // Small values
        self::assertSame([0x01], Helpers::encodeTu64(gmp_init(1)));
        self::assertSame([0xFF], Helpers::encodeTu64(gmp_init(255)));

        // Two bytes
        self::assertSame([0x01, 0x00], Helpers::encodeTu64(gmp_init(256)));

        // Round-trip
        $values = [gmp_init(0), gmp_init(1), gmp_init(255), gmp_init(256), gmp_init(100000), gmp_init('1000000000000')];
        foreach ($values as $val) {
            $encoded = Helpers::encodeTu64($val);
            $decoded = Helpers::decodeTu64($encoded);
            self::assertSame(0, gmp_cmp($val, $decoded), sprintf('tu64 round-trip failed for %s', gmp_strval($val)));
        }
    }
}
