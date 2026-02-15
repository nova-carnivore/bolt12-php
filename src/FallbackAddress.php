<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a fallback address for on-chain payments.
 */
final readonly class FallbackAddress
{
    /**
     * @param int $version Witness version (0-16)
     * @param string $address Raw address bytes (hex)
     */
    public function __construct(
        public int $version,
        public string $address,
    ) {
    }

    /**
     * Encode this fallback address to bytes.
     *
     * Format: u8 version, u16 len, len*byte address.
     *
     * @return list<int>
     */
    public function toBytes(): array
    {
        $addrBytes = $this->address !== '' ? Helpers::hexToBytes($this->address) : [];
        $len = count($addrBytes);

        return Helpers::concatBytes(
            [$this->version],
            Helpers::intToBytes($len, 2),
            $addrBytes,
        );
    }

    /**
     * Decode multiple fallback addresses from concatenated bytes.
     *
     * @param list<int> $bytes
     * @return list<self>
     */
    public static function decodeMultiple(array $bytes): array
    {
        $result = [];
        $offset = 0;
        $total = count($bytes);

        while ($offset < $total) {
            if ($offset + 3 > $total) {
                throw new Exception\DecodeException('Malformed fallback address: truncated entry');
            }

            $version = $bytes[$offset];
            $offset++;
            $len = Helpers::bytesToInt(array_slice($bytes, $offset, 2));
            $offset += 2;

            if ($offset + $len > $total) {
                throw new Exception\DecodeException('Malformed fallback address: truncated address');
            }

            $address = $len > 0 ? Helpers::bytesToHex(array_slice($bytes, $offset, $len)) : '';
            $offset += $len;

            $result[] = new self($version, $address);
        }

        return $result;
    }

    /**
     * Encode multiple fallback addresses to bytes.
     *
     * @param list<self> $addresses
     * @return list<int>
     */
    public static function encodeMultiple(array $addresses): array
    {
        $result = [];
        foreach ($addresses as $addr) {
            foreach ($addr->toBytes() as $b) {
                $result[] = $b;
            }
        }

        return $result;
    }
}
