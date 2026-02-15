<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

use Nova\Bitcoin\Bolt12\Exception\DecodeException;

/**
 * BOLT 12 bech32 encoding/decoding WITHOUT checksum.
 *
 * Per BOLT 12 spec: "There is no checksum, unlike bech32m."
 * Also handles `+` concatenation and whitespace per spec.
 */
final class Bech32
{
    private const string CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

    /**
     * Encode HRP + 5-bit data words to a BOLT 12 bech32 string (no checksum).
     *
     * @param list<int> $data 5-bit words
     */
    public static function encode(string $hrp, array $data): string
    {
        $result = $hrp . '1';
        foreach ($data as $v) {
            $result .= self::CHARSET[$v];
        }

        return $result;
    }

    /**
     * Decode a BOLT 12 bech32 string (no checksum) into HRP and 5-bit data words.
     * Handles `+` concatenation and whitespace per spec.
     *
     * @return array{hrp: string, data: list<int>}
     * @throws DecodeException
     */
    public static function decode(string $str): array
    {
        // Strip `+` followed by optional whitespace (per BOLT 12 spec)
        $cleaned = preg_replace('/\+\s*/', '', $str);
        if ($cleaned === null) {
            throw new DecodeException('Invalid bolt12 string');
        }

        $lower = strtolower($cleaned);
        $upper = strtoupper($cleaned);

        if ($cleaned !== $lower && $cleaned !== $upper) {
            throw new DecodeException('Mixed case in bolt12 string');
        }

        $input = $lower;
        $sepIndex = strpos($input, '1');

        if ($sepIndex === false || $sepIndex < 1) {
            throw new DecodeException('Invalid bolt12 string format: missing separator');
        }

        $hrp = substr($input, 0, $sepIndex);
        $dataStr = substr($input, $sepIndex + 1);

        if ($dataStr === '') {
            throw new DecodeException('Invalid bolt12 string format: empty data');
        }

        $data = [];
        for ($i = 0; $i < strlen($dataStr); $i++) {
            $idx = strpos(self::CHARSET, $dataStr[$i]);
            if ($idx === false) {
                throw new DecodeException(
                    sprintf('Invalid character in bolt12 string: \'%s\'', $dataStr[$i]),
                );
            }
            $data[] = $idx;
        }

        return [
            'hrp' => $hrp,
            'data' => $data,
        ];
    }

    /**
     * Convert between bit widths (e.g. 5-bit to 8-bit or vice versa).
     *
     * @param list<int> $data Input words
     * @param int $fromBits Bits per input word
     * @param int $toBits Bits per output word
     * @param bool $pad Whether to pad the output with zeroes
     * @return list<int> Output words
     * @throws DecodeException
     */
    public static function convertBits(array $data, int $fromBits, int $toBits, bool $pad): array
    {
        $value = 0;
        $bits = 0;
        $result = [];
        $maxv = (1 << $toBits) - 1;

        foreach ($data as $d) {
            $value = ($value << $fromBits) | $d;
            $bits += $fromBits;
            while ($bits >= $toBits) {
                $bits -= $toBits;
                $result[] = ($value >> $bits) & $maxv;
            }
        }

        if ($pad) {
            if ($bits > 0) {
                $result[] = ($value << ($toBits - $bits)) & $maxv;
            }
        } else {
            if ($bits >= $fromBits) {
                throw new DecodeException('Excess padding');
            }
            if (($value << ($toBits - $bits)) & $maxv) {
                throw new DecodeException('Non-zero padding');
            }
        }

        return $result;
    }
}
