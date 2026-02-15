<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents blinded payment info per the BOLT 12 spec.
 *
 * Format: u32 fee_base_msat, u32 fee_proportional_millionths,
 * u16 cltv_expiry_delta, u64 htlc_minimum_msat, u64 htlc_maximum_msat,
 * u16 flen, flen*byte features.
 */
final readonly class BlindedPayInfo
{
    /**
     * @param int $feeBaseMsat Base fee in millisatoshis
     * @param int $feeProportionalMillionths Proportional fee in millionths
     * @param int $cltvExpiryDelta CLTV expiry delta
     * @param \GMP $htlcMinimumMsat Minimum HTLC in millisatoshis
     * @param \GMP $htlcMaximumMsat Maximum HTLC in millisatoshis
     * @param string $features Feature bits (hex, empty string for none)
     */
    public function __construct(
        public int $feeBaseMsat,
        public int $feeProportionalMillionths,
        public int $cltvExpiryDelta,
        public \GMP $htlcMinimumMsat,
        public \GMP $htlcMaximumMsat,
        public string $features = '',
    ) {
    }

    /**
     * Encode this payinfo to bytes.
     *
     * @return list<int>
     */
    public function toBytes(): array
    {
        $bytes = Helpers::intToBytes($this->feeBaseMsat, 4);
        $bytes = Helpers::concatBytes($bytes, Helpers::intToBytes($this->feeProportionalMillionths, 4));
        $bytes = Helpers::concatBytes($bytes, Helpers::intToBytes($this->cltvExpiryDelta, 2));
        $bytes = Helpers::concatBytes($bytes, Helpers::gmpToBytes($this->htlcMinimumMsat, 8));
        $bytes = Helpers::concatBytes($bytes, Helpers::gmpToBytes($this->htlcMaximumMsat, 8));

        $featureBytes = $this->features !== '' ? Helpers::hexToBytes($this->features) : [];
        $bytes = Helpers::concatBytes($bytes, Helpers::intToBytes(count($featureBytes), 2));
        $bytes = Helpers::concatBytes($bytes, $featureBytes);

        return $bytes;
    }

    /**
     * Decode multiple payinfo entries from concatenated bytes.
     *
     * @param list<int> $bytes
     * @return list<self>
     */
    public static function decodeMultiple(array $bytes): array
    {
        $result = [];
        $offset = 0;
        $len = count($bytes);

        while ($offset < $len) {
            // Minimum size: 4+4+2+8+8+2 = 28 bytes
            if ($offset + 28 > $len) {
                throw new Exception\DecodeException('Malformed blinded_payinfo: truncated entry');
            }

            $feeBaseMsat = Helpers::bytesToInt(array_slice($bytes, $offset, 4));
            $offset += 4;
            $feeProportionalMillionths = Helpers::bytesToInt(array_slice($bytes, $offset, 4));
            $offset += 4;
            $cltvExpiryDelta = Helpers::bytesToInt(array_slice($bytes, $offset, 2));
            $offset += 2;
            $htlcMinimumMsat = Helpers::bytesToGmp(array_slice($bytes, $offset, 8));
            $offset += 8;
            $htlcMaximumMsat = Helpers::bytesToGmp(array_slice($bytes, $offset, 8));
            $offset += 8;
            $flen = Helpers::bytesToInt(array_slice($bytes, $offset, 2));
            $offset += 2;

            if ($offset + $flen > $len) {
                throw new Exception\DecodeException('Malformed blinded_payinfo: truncated features');
            }
            $features = $flen > 0 ? Helpers::bytesToHex(array_slice($bytes, $offset, $flen)) : '';
            $offset += $flen;

            $result[] = new self(
                feeBaseMsat: $feeBaseMsat,
                feeProportionalMillionths: $feeProportionalMillionths,
                cltvExpiryDelta: $cltvExpiryDelta,
                htlcMinimumMsat: $htlcMinimumMsat,
                htlcMaximumMsat: $htlcMaximumMsat,
                features: $features,
            );
        }

        return $result;
    }

    /**
     * Encode multiple payinfo entries to bytes.
     *
     * @param list<self> $infos
     * @return list<int>
     */
    public static function encodeMultiple(array $infos): array
    {
        $result = [];
        foreach ($infos as $info) {
            foreach ($info->toBytes() as $b) {
                $result[] = $b;
            }
        }

        return $result;
    }
}
