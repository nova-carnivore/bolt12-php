<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a blinded path as defined in BOLT 12.
 */
final readonly class BlindedPath
{
    /**
     * @param string $blindingPubkey 33-byte compressed public key (hex)
     * @param list<OnionMessageHop> $hops Path hops
     */
    public function __construct(
        public string $blindingPubkey,
        public array $hops,
    ) {
    }

    /**
     * Encode this blinded path to bytes.
     *
     * Format: 33-byte blinding_pubkey, 1-byte num_hops,
     * then per hop: 33-byte node_id, u16 encrypted_data_len, encrypted_data.
     *
     * @return list<int>
     */
    public function toBytes(): array
    {
        $bytes = Helpers::hexToBytes($this->blindingPubkey);
        $bytes[] = count($this->hops);

        foreach ($this->hops as $hop) {
            foreach (Helpers::hexToBytes($hop->nodeId) as $b) {
                $bytes[] = $b;
            }
            $payload = Helpers::hexToBytes($hop->encryptedData);
            $len = count($payload);
            $bytes[] = ($len >> 8) & 0xFF;
            $bytes[] = $len & 0xFF;
            foreach ($payload as $b) {
                $bytes[] = $b;
            }
        }

        return $bytes;
    }

    /**
     * Decode blinded paths from a byte array.
     *
     * @param list<int> $bytes
     * @return list<self>
     */
    public static function decodeMultiple(array $bytes): array
    {
        $paths = [];
        $offset = 0;
        $len = count($bytes);

        while ($offset < $len) {
            if ($offset + 33 > $len) {
                throw new Exception\DecodeException('Malformed blinded path: missing blinding_pubkey');
            }
            $blindingPubkey = Helpers::bytesToHex(array_slice($bytes, $offset, 33));
            $offset += 33;

            if ($offset >= $len) {
                throw new Exception\DecodeException('Malformed blinded path: missing num_hops');
            }
            $numHops = $bytes[$offset];
            $offset++;

            $hops = [];
            for ($i = 0; $i < $numHops; $i++) {
                if ($offset + 33 > $len) {
                    throw new Exception\DecodeException('Malformed blinded path: missing hop node_id');
                }
                $nodeId = Helpers::bytesToHex(array_slice($bytes, $offset, 33));
                $offset += 33;

                if ($offset + 2 > $len) {
                    throw new Exception\DecodeException('Malformed blinded path: missing encrypted_data_len');
                }
                $payloadLen = ($bytes[$offset] << 8) | $bytes[$offset + 1];
                $offset += 2;

                if ($offset + $payloadLen > $len) {
                    throw new Exception\DecodeException('Malformed blinded path: truncated encrypted_data');
                }
                $encryptedData = Helpers::bytesToHex(array_slice($bytes, $offset, $payloadLen));
                $offset += $payloadLen;

                $hops[] = new OnionMessageHop($nodeId, $encryptedData);
            }

            $paths[] = new self($blindingPubkey, $hops);
        }

        return $paths;
    }

    /**
     * Encode multiple blinded paths to bytes.
     *
     * @param list<self> $paths
     * @return list<int>
     */
    public static function encodeMultiple(array $paths): array
    {
        $result = [];
        foreach ($paths as $path) {
            foreach ($path->toBytes() as $b) {
                $result[] = $b;
            }
        }

        return $result;
    }
}
