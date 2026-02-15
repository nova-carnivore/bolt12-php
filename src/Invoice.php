<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a decoded BOLT 12 Invoice (lni1...).
 *
 * Invoices are a payment request with a BIP-340 Schnorr signature.
 */
final readonly class Invoice
{
    /**
     * @param list<TlvEntry> $tlvs Raw TLV entries
     * @param list<BlindedPath> $invoicePaths Blinded paths for payment
     * @param list<BlindedPayInfo> $blindedPayInfo Payment info for each path
     * @param \GMP $createdAt Unix timestamp
     * @param string $paymentHash SHA256 payment hash (hex, 32 bytes)
     * @param \GMP $amountMsat Invoice amount in millisatoshis
     * @param string $nodeId 33-byte compressed node public key (hex)
     * @param string $signature BIP-340 signature (hex, 64 bytes)
     * @param int|null $relativeExpiry Seconds from creation
     * @param list<FallbackAddress>|null $fallbacks Fallback on-chain addresses
     * @param string|null $invoiceFeatures Feature bits (hex)
     * @param string|null $invreqMetadata Mirrored invreq_metadata (hex)
     * @param string|null $invreqChain Mirrored invreq_chain (hex)
     * @param \GMP|null $invreqAmountMsat Mirrored invreq_amount
     * @param string|null $invreqFeatures Mirrored invreq_features (hex)
     * @param \GMP|null $invreqQuantity Mirrored invreq_quantity
     * @param string|null $invreqPayerId Mirrored invreq_payer_id (hex)
     * @param string|null $invreqPayerNote Mirrored invreq_payer_note
     * @param list<BlindedPath>|null $invreqPaths Mirrored invreq_paths
     * @param Bip353Name|null $invreqBip353Name Mirrored invreq_bip_353_name
     * @param list<string>|null $offerChains Mirrored offer_chains (hex)
     * @param string|null $offerMetadata Mirrored offer_metadata (hex)
     * @param string|null $offerCurrency Mirrored offer_currency
     * @param \GMP|null $offerAmountMsat Mirrored offer_amount
     * @param string|null $offerDescription Mirrored offer_description
     * @param string|null $offerFeatures Mirrored offer_features (hex)
     * @param \GMP|null $offerAbsoluteExpiry Mirrored offer_absolute_expiry
     * @param list<BlindedPath>|null $offerPaths Mirrored offer_paths
     * @param string|null $offerIssuer Mirrored offer_issuer
     * @param \GMP|null $offerQuantityMax Mirrored offer_quantity_max
     * @param string|null $offerIssuerId Mirrored offer_issuer_id (hex)
     */
    public function __construct(
        public array $tlvs,
        public array $invoicePaths,
        public array $blindedPayInfo,
        public \GMP $createdAt,
        public string $paymentHash,
        public \GMP $amountMsat,
        public string $nodeId,
        public string $signature,
        public ?int $relativeExpiry = null,
        public ?array $fallbacks = null,
        public ?string $invoiceFeatures = null,
        public ?string $invreqMetadata = null,
        public ?string $invreqChain = null,
        public ?\GMP $invreqAmountMsat = null,
        public ?string $invreqFeatures = null,
        public ?\GMP $invreqQuantity = null,
        public ?string $invreqPayerId = null,
        public ?string $invreqPayerNote = null,
        public ?array $invreqPaths = null,
        public ?Bip353Name $invreqBip353Name = null,
        public ?array $offerChains = null,
        public ?string $offerMetadata = null,
        public ?string $offerCurrency = null,
        public ?\GMP $offerAmountMsat = null,
        public ?string $offerDescription = null,
        public ?string $offerFeatures = null,
        public ?\GMP $offerAbsoluteExpiry = null,
        public ?array $offerPaths = null,
        public ?string $offerIssuer = null,
        public ?\GMP $offerQuantityMax = null,
        public ?string $offerIssuerId = null,
    ) {
    }

    /**
     * Check if this invoice has expired.
     * Default expiry is 7200 seconds per spec.
     */
    public function isExpired(): bool
    {
        $expiry = $this->relativeExpiry ?? 7200;
        $expiresAt = gmp_add($this->createdAt, gmp_init($expiry));

        return time() > gmp_intval($expiresAt);
    }
}
