<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

use Nova\Bitcoin\Bolt12\Exception\DecodeException;
use Nova\Bitcoin\Bolt12\Exception\EncodeException;

/**
 * TLV (Type-Length-Value) stream encoding and decoding for BOLT 12.
 *
 * Per BOLT 1, types and lengths use BigSize encoding.
 */
final class TlvStream
{
    /**
     * Encode a BigSize value to bytes.
     *
     * BigSize encoding:
     * - 0x00-0xFC: 1 byte
     * - 0xFD-0xFFFF: 0xFD followed by 2-byte big-endian u16
     * - 0x10000-0xFFFFFFFF: 0xFE followed by 4-byte big-endian u32
     * - 0x100000000-0xFFFFFFFFFFFFFFFF: 0xFF followed by 8-byte big-endian u64
     *
     * @return list<int>
     */
    public static function encodeBigSize(\GMP $value): array
    {
        if (gmp_cmp($value, 0) < 0) {
            throw new EncodeException('BigSize cannot be negative');
        }

        if (gmp_cmp($value, 0xFC) <= 0) {
            return [gmp_intval($value)];
        }

        if (gmp_cmp($value, 0xFFFF) <= 0) {
            $v = gmp_intval($value);

            return [0xFD, ($v >> 8) & 0xFF, $v & 0xFF];
        }

        if (gmp_cmp($value, gmp_init('4294967295')) <= 0) { // 0xFFFFFFFF
            $v = gmp_intval($value);

            return [0xFE, ($v >> 24) & 0xFF, ($v >> 16) & 0xFF, ($v >> 8) & 0xFF, $v & 0xFF];
        }

        // 8-byte u64
        $bytes = [0xFF];
        for ($i = 7; $i >= 0; $i--) {
            $shifted = gmp_div_q($value, gmp_pow(gmp_init(2), $i * 8));
            $bytes[] = gmp_intval(gmp_and($shifted, gmp_init(0xFF)));
        }

        return $bytes;
    }

    /**
     * Decode a BigSize value from a byte array at a given offset.
     *
     * @param list<int> $bytes
     * @return array{value: \GMP, offset: int} Decoded value and new offset
     * @throws DecodeException
     */
    public static function decodeBigSize(array $bytes, int $offset): array
    {
        if ($offset >= count($bytes)) {
            throw new DecodeException('Invalid TLV: unexpected end of stream');
        }

        $first = $bytes[$offset];

        if ($first <= 0xFC) {
            return ['value' => gmp_init($first), 'offset' => $offset + 1];
        }

        if ($first === 0xFD) {
            if ($offset + 3 > count($bytes)) {
                throw new DecodeException('Invalid BigSize: truncated u16');
            }
            $val = ($bytes[$offset + 1] << 8) | $bytes[$offset + 2];
            if ($val < 0xFD) {
                throw new DecodeException('Invalid BigSize: non-minimal encoding');
            }

            return ['value' => gmp_init($val), 'offset' => $offset + 3];
        }

        if ($first === 0xFE) {
            if ($offset + 5 > count($bytes)) {
                throw new DecodeException('Invalid BigSize: truncated u32');
            }
            $val = ($bytes[$offset + 1] << 24)
                | ($bytes[$offset + 2] << 16)
                | ($bytes[$offset + 3] << 8)
                | $bytes[$offset + 4];
            // Ensure unsigned
            $gmpVal = gmp_init(sprintf('%u', $val));
            if (gmp_cmp($gmpVal, gmp_init(0x10000)) < 0) {
                throw new DecodeException('Invalid BigSize: non-minimal encoding');
            }

            return ['value' => $gmpVal, 'offset' => $offset + 5];
        }

        // first === 0xFF
        if ($offset + 9 > count($bytes)) {
            throw new DecodeException('Invalid BigSize: truncated u64');
        }
        $val = gmp_init(0);
        for ($i = 1; $i <= 8; $i++) {
            $val = gmp_or(gmp_mul($val, gmp_init(256)), gmp_init($bytes[$offset + $i]));
        }
        if (gmp_cmp($val, gmp_init('4294967296')) < 0) { // 0x100000000
            throw new DecodeException('Invalid BigSize: non-minimal encoding');
        }

        return ['value' => $val, 'offset' => $offset + 9];
    }

    /**
     * Encode an array of TLV entries into a byte array.
     *
     * @param list<TlvEntry> $entries
     * @return list<int>
     */
    public static function encode(array $entries): array
    {
        $result = [];
        foreach ($entries as $entry) {
            foreach (self::encodeBigSize($entry->type) as $b) {
                $result[] = $b;
            }
            foreach (self::encodeBigSize(gmp_init(count($entry->value))) as $b) {
                $result[] = $b;
            }
            foreach ($entry->value as $b) {
                $result[] = $b;
            }
        }

        return $result;
    }

    /**
     * Decode a byte array into an array of TLV entries.
     *
     * @param list<int> $bytes
     * @return list<TlvEntry>
     * @throws DecodeException
     */
    public static function decode(array $bytes): array
    {
        $entries = [];
        $offset = 0;

        while ($offset < count($bytes)) {
            $typeResult = self::decodeBigSize($bytes, $offset);
            $offset = $typeResult['offset'];

            $lengthResult = self::decodeBigSize($bytes, $offset);
            $offset = $lengthResult['offset'];

            $len = gmp_intval($lengthResult['value']);
            if ($offset + $len > count($bytes)) {
                throw new DecodeException('Invalid TLV: truncated value');
            }

            $value = array_slice($bytes, $offset, $len);
            $offset += $len;

            $entries[] = new TlvEntry($typeResult['value'], $value);
        }

        return $entries;
    }

    /**
     * Serialize a single TLV entry as its on-wire bytes.
     *
     * @return list<int>
     */
    public static function serializeEntry(TlvEntry $entry): array
    {
        return Helpers::concatBytes(
            self::encodeBigSize($entry->type),
            self::encodeBigSize(gmp_init(count($entry->value))),
            $entry->value,
        );
    }

    /**
     * Sort TLV entries by type in ascending order.
     *
     * @param list<TlvEntry> $entries
     * @return list<TlvEntry>
     */
    public static function sortByType(array $entries): array
    {
        usort($entries, static fn (TlvEntry $a, TlvEntry $b): int => gmp_cmp($a->type, $b->type));

        return $entries;
    }
}
