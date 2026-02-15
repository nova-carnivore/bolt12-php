<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a decoded BOLT 12 Invoice Request (lnr1...).
 *
 * Invoice Requests are a request for an invoice.
 * They require a BIP-340 Schnorr signature.
 */
final readonly class InvoiceRequest
{
    /**
     * @param list<TlvEntry> $tlvs Raw TLV entries
     * @param string $invreqMetadata Unique metadata (hex)
     * @param string $payerId 33-byte compressed payer public key (hex)
     * @param string $signature BIP-340 signature (hex, 64 bytes)
     * @param \GMP|null $amountMsat Amount in millisatoshis
     * @param \GMP|null $quantity Quantity requested
     * @param string|null $payerNote Payer note (UTF-8)
     * @param list<BlindedPath>|null $invreqPaths Payer's blinded paths
     * @param string|null $invreqChain Chain hash (hex)
     * @param string|null $invreqFeatures Feature bits (hex)
     * @param Bip353Name|null $bip353Name BIP-353 name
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
        public string $invreqMetadata,
        public string $payerId,
        public string $signature,
        public ?\GMP $amountMsat = null,
        public ?\GMP $quantity = null,
        public ?string $payerNote = null,
        public ?array $invreqPaths = null,
        public ?string $invreqChain = null,
        public ?string $invreqFeatures = null,
        public ?Bip353Name $bip353Name = null,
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
}
