<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

use Nova\Bitcoin\Bolt12\Exception\DecodeException;

/**
 * Static utility helpers for BOLT 12 byte/string/number conversions.
 */
final class Helpers
{
    /**
     * Convert a hex string to a byte array.
     *
     * @return list<int>
     * @throws DecodeException
     */
    public static function hexToBytes(string $hex): array
    {
        if (strlen($hex) % 2 !== 0) {
            throw new DecodeException('Hex string must have even length');
        }

        $bytes = [];
        for ($i = 0; $i < strlen($hex); $i += 2) {
            $bytes[] = (int) hexdec(substr($hex, $i, 2));
        }

        return $bytes;
    }

    /**
     * Convert a byte array to a hex string.
     *
     * @param list<int> $bytes
     */
    public static function bytesToHex(array $bytes): string
    {
        $hex = '';
        foreach ($bytes as $b) {
            $hex .= str_pad(dechex($b & 0xFF), 2, '0', STR_PAD_LEFT);
        }

        return $hex;
    }

    /**
     * Convert a UTF-8 string to a byte array.
     *
     * @return list<int>
     */
    public static function stringToBytes(string $str): array
    {
        $bytes = [];
        for ($i = 0; $i < strlen($str); $i++) {
            $bytes[] = ord($str[$i]);
        }

        return $bytes;
    }

    /**
     * Convert a byte array to a UTF-8 string.
     *
     * @param list<int> $bytes
     */
    public static function bytesToString(array $bytes): string
    {
        $str = '';
        foreach ($bytes as $b) {
            $str .= chr($b & 0xFF);
        }

        return $str;
    }

    /**
     * Convert big-endian bytes to a GMP integer.
     *
     * @param list<int> $bytes
     */
    public static function bytesToGmp(array $bytes): \GMP
    {
        if ($bytes === []) {
            return gmp_init(0);
        }

        return gmp_init(self::bytesToHex($bytes), 16);
    }

    /**
     * Convert a GMP integer to big-endian bytes with fixed length.
     *
     * @return list<int>
     */
    public static function gmpToBytes(\GMP $num, int $length): array
    {
        $hex = gmp_strval($num, 16);
        $hex = str_pad($hex, $length * 2, '0', STR_PAD_LEFT);

        return self::hexToBytes($hex);
    }

    /**
     * Convert big-endian bytes to an integer (for small values).
     *
     * @param list<int> $bytes
     */
    public static function bytesToInt(array $bytes): int
    {
        $result = 0;
        foreach ($bytes as $byte) {
            $result = ($result << 8) | ($byte & 0xFF);
        }

        return $result;
    }

    /**
     * Convert an integer to big-endian bytes with a fixed byte count.
     *
     * @return list<int>
     */
    public static function intToBytes(int $num, int $length): array
    {
        $hex = str_pad(dechex($num), $length * 2, '0', STR_PAD_LEFT);

        return self::hexToBytes($hex);
    }

    /**
     * Encode a tu64 (truncated unsigned 64-bit integer) from a GMP value.
     * Uses minimal encoding: strips leading zero bytes.
     *
     * @return list<int>
     */
    public static function encodeTu64(\GMP $value): array
    {
        if (gmp_cmp($value, 0) === 0) {
            return [];
        }

        $hex = gmp_strval($value, 16);
        if (strlen($hex) % 2 !== 0) {
            $hex = '0' . $hex;
        }

        return self::hexToBytes($hex);
    }

    /**
     * Decode a tu64 byte array into a GMP integer.
     *
     * @param list<int> $bytes
     */
    public static function decodeTu64(array $bytes): \GMP
    {
        if ($bytes === []) {
            return gmp_init(0);
        }

        return gmp_init(self::bytesToHex($bytes), 16);
    }

    /**
     * Concatenate multiple byte arrays.
     *
     * @param list<int> ...$arrays
     * @return list<int>
     */
    public static function concatBytes(array ...$arrays): array
    {
        $result = [];
        foreach ($arrays as $arr) {
            foreach ($arr as $b) {
                $result[] = $b;
            }
        }

        return $result;
    }

    /**
     * Convert a byte array to a binary string.
     *
     * @param list<int> $bytes
     */
    public static function bytesToBinary(array $bytes): string
    {
        $str = '';
        foreach ($bytes as $b) {
            $str .= chr($b & 0xFF);
        }

        return $str;
    }

    /**
     * Convert a binary string to a byte array.
     *
     * @return list<int>
     */
    public static function binaryToBytes(string $binary): array
    {
        $bytes = [];
        for ($i = 0; $i < strlen($binary); $i++) {
            $bytes[] = ord($binary[$i]);
        }

        return $bytes;
    }
}
