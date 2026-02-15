<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a decoded BOLT 12 Offer (lno1...).
 *
 * Offers are a precursor to an invoice_request: readers will request an invoice
 * based on the offer. Offers do NOT require a signature.
 */
final readonly class Offer
{
    /**
     * @param list<TlvEntry> $tlvs Raw TLV entries
     * @param list<string>|null $chains Array of 32-byte chain hashes (hex)
     * @param string|null $metadata Arbitrary metadata (hex)
     * @param string|null $currency ISO 4217 currency code
     * @param \GMP|null $amountMsat Amount in millisatoshis (or currency units)
     * @param string|null $description Human-readable description
     * @param string|null $features Feature bits (hex)
     * @param \GMP|null $absoluteExpiry Seconds from epoch
     * @param list<BlindedPath>|null $paths Blinded paths to the issuer
     * @param string|null $issuer Human-readable issuer name
     * @param \GMP|null $quantityMax Maximum quantity per invoice (0 = unlimited)
     * @param string|null $issuerId 33-byte compressed public key (hex)
     * @param string|null $signature Optional BIP-340 signature (hex, 64 bytes)
     */
    public function __construct(
        public array $tlvs,
        public ?array $chains = null,
        public ?string $metadata = null,
        public ?string $currency = null,
        public ?\GMP $amountMsat = null,
        public ?string $description = null,
        public ?string $features = null,
        public ?\GMP $absoluteExpiry = null,
        public ?array $paths = null,
        public ?string $issuer = null,
        public ?\GMP $quantityMax = null,
        public ?string $issuerId = null,
        public ?string $signature = null,
    ) {
    }

    /**
     * Check if this offer has expired.
     */
    public function isExpired(): bool
    {
        if ($this->absoluteExpiry === null) {
            return false;
        }

        return time() > gmp_intval($this->absoluteExpiry);
    }
}
