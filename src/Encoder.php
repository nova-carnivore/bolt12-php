<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

use Nova\Bitcoin\Bolt12\Exception\EncodeException;

/**
 * BOLT 12 message encoder.
 *
 * Encodes offers (lno), invoice requests (lnr), invoices (lni),
 * and invoice errors as TLV streams.
 */
final class Encoder
{
    /**
     * Encode a BOLT 12 Offer (lno1...).
     *
     * Offers are NOT signed per the spec.
     *
     * @param string|null $issuerId 33-byte compressed public key (hex)
     * @param string|null $description Human-readable description
     * @param \GMP|null $amountMsat Amount in millisatoshis
     * @param string|null $currency ISO 4217 currency code
     * @param list<string>|null $chains Array of 32-byte chain hashes (hex)
     * @param string|null $metadata Arbitrary metadata (hex)
     * @param \GMP|null $absoluteExpiry Seconds from epoch
     * @param list<BlindedPath>|null $paths Blinded paths to the issuer
     * @param string|null $issuer Human-readable issuer name
     * @param \GMP|null $quantityMax Maximum quantity (0 = unlimited)
     * @param string|null $features Feature bits (hex)
     */
    public static function encodeOffer(
        ?string $issuerId = null,
        ?string $description = null,
        ?\GMP $amountMsat = null,
        ?string $currency = null,
        ?array $chains = null,
        ?string $metadata = null,
        ?\GMP $absoluteExpiry = null,
        ?array $paths = null,
        ?string $issuer = null,
        ?\GMP $quantityMax = null,
        ?string $features = null,
    ): string {
        // Validation
        if ($issuerId === null && ($paths === null || $paths === [])) {
            throw new EncodeException('Offer must have either issuerId or paths');
        }
        if ($amountMsat !== null && $description === null) {
            throw new EncodeException('Offer with amount must have a description');
        }
        if ($currency !== null && $amountMsat === null) {
            throw new EncodeException('Offer with currency must have an amount');
        }

        $tlvs = [];

        if ($chains !== null) {
            $chainBytes = [];
            foreach ($chains as $chain) {
                $chainBytes = Helpers::concatBytes($chainBytes, Helpers::hexToBytes($chain));
            }
            $tlvs[] = TlvEntry::fromInt(2, $chainBytes);
        }
        if ($metadata !== null) {
            $tlvs[] = TlvEntry::fromInt(4, Helpers::hexToBytes($metadata));
        }
        if ($currency !== null) {
            $tlvs[] = TlvEntry::fromInt(6, Helpers::stringToBytes($currency));
        }
        if ($amountMsat !== null) {
            $tlvs[] = TlvEntry::fromInt(8, Helpers::encodeTu64($amountMsat));
        }
        if ($description !== null) {
            $tlvs[] = TlvEntry::fromInt(10, Helpers::stringToBytes($description));
        }
        if ($features !== null) {
            $tlvs[] = TlvEntry::fromInt(12, Helpers::hexToBytes($features));
        }
        if ($absoluteExpiry !== null) {
            $tlvs[] = TlvEntry::fromInt(14, Helpers::encodeTu64($absoluteExpiry));
        }
        if ($paths !== null) {
            $tlvs[] = TlvEntry::fromInt(16, BlindedPath::encodeMultiple($paths));
        }
        if ($issuer !== null) {
            $tlvs[] = TlvEntry::fromInt(18, Helpers::stringToBytes($issuer));
        }
        if ($quantityMax !== null) {
            $tlvs[] = TlvEntry::fromInt(20, Helpers::encodeTu64($quantityMax));
        }
        if ($issuerId !== null) {
            $tlvs[] = TlvEntry::fromInt(22, Helpers::hexToBytes($issuerId));
        }

        $tlvs = TlvStream::sortByType($tlvs);

        return self::encodeTlvsToString('lno', $tlvs);
    }

    /**
     * Encode a BOLT 12 Invoice Request (lnr1...).
     *
     * The invoice request is automatically signed using the payer's private key.
     *
     * @param string $invreqMetadata Unique metadata (hex)
     * @param string $payerId 33-byte compressed payer public key (hex)
     * @param string $payerPrivateKey 32-byte private key (hex)
     * @param \GMP|null $amountMsat Amount in millisatoshis
     * @param \GMP|null $quantity Quantity requested
     * @param string|null $payerNote Payer note
     * @param list<BlindedPath>|null $invreqPaths Payer's blinded paths
     * @param string|null $invreqChain Chain hash (hex)
     * @param string|null $invreqFeatures Feature bits (hex)
     * @param Bip353Name|null $bip353Name BIP-353 name
     * @param list<string>|null $offerChains Mirrored offer_chains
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
    public static function encodeInvoiceRequest(
        string $invreqMetadata,
        string $payerId,
        string $payerPrivateKey,
        ?\GMP $amountMsat = null,
        ?\GMP $quantity = null,
        ?string $payerNote = null,
        ?array $invreqPaths = null,
        ?string $invreqChain = null,
        ?string $invreqFeatures = null,
        ?Bip353Name $bip353Name = null,
        ?array $offerChains = null,
        ?string $offerMetadata = null,
        ?string $offerCurrency = null,
        ?\GMP $offerAmountMsat = null,
        ?string $offerDescription = null,
        ?string $offerFeatures = null,
        ?\GMP $offerAbsoluteExpiry = null,
        ?array $offerPaths = null,
        ?string $offerIssuer = null,
        ?\GMP $offerQuantityMax = null,
        ?string $offerIssuerId = null,
    ): string {
        if ($invreqMetadata === '') {
            throw new EncodeException('Invoice request must have invreq_metadata');
        }
        if (strlen($payerId) !== 66) {
            throw new EncodeException('Invoice request must have a valid payerId (33-byte compressed public key)');
        }
        if (strlen($payerPrivateKey) !== 64) {
            throw new EncodeException('Invoice request must have a valid payerPrivateKey (32 bytes)');
        }

        $tlvs = [];

        // invreq_metadata (TLV 0)
        $tlvs[] = TlvEntry::fromInt(0, Helpers::hexToBytes($invreqMetadata));

        // Mirrored offer fields
        if ($offerChains !== null) {
            $chainBytes = [];
            foreach ($offerChains as $chain) {
                $chainBytes = Helpers::concatBytes($chainBytes, Helpers::hexToBytes($chain));
            }
            $tlvs[] = TlvEntry::fromInt(2, $chainBytes);
        }
        if ($offerMetadata !== null) {
            $tlvs[] = TlvEntry::fromInt(4, Helpers::hexToBytes($offerMetadata));
        }
        if ($offerCurrency !== null) {
            $tlvs[] = TlvEntry::fromInt(6, Helpers::stringToBytes($offerCurrency));
        }
        if ($offerAmountMsat !== null) {
            $tlvs[] = TlvEntry::fromInt(8, Helpers::encodeTu64($offerAmountMsat));
        }
        if ($offerDescription !== null) {
            $tlvs[] = TlvEntry::fromInt(10, Helpers::stringToBytes($offerDescription));
        }
        if ($offerFeatures !== null) {
            $tlvs[] = TlvEntry::fromInt(12, Helpers::hexToBytes($offerFeatures));
        }
        if ($offerAbsoluteExpiry !== null) {
            $tlvs[] = TlvEntry::fromInt(14, Helpers::encodeTu64($offerAbsoluteExpiry));
        }
        if ($offerPaths !== null) {
            $tlvs[] = TlvEntry::fromInt(16, BlindedPath::encodeMultiple($offerPaths));
        }
        if ($offerIssuer !== null) {
            $tlvs[] = TlvEntry::fromInt(18, Helpers::stringToBytes($offerIssuer));
        }
        if ($offerQuantityMax !== null) {
            $tlvs[] = TlvEntry::fromInt(20, Helpers::encodeTu64($offerQuantityMax));
        }
        if ($offerIssuerId !== null) {
            $tlvs[] = TlvEntry::fromInt(22, Helpers::hexToBytes($offerIssuerId));
        }

        // Invoice request specific fields
        if ($invreqChain !== null) {
            $tlvs[] = TlvEntry::fromInt(80, Helpers::hexToBytes($invreqChain));
        }
        if ($amountMsat !== null) {
            $tlvs[] = TlvEntry::fromInt(82, Helpers::encodeTu64($amountMsat));
        }
        if ($invreqFeatures !== null) {
            $tlvs[] = TlvEntry::fromInt(84, Helpers::hexToBytes($invreqFeatures));
        }
        if ($quantity !== null) {
            $tlvs[] = TlvEntry::fromInt(86, Helpers::encodeTu64($quantity));
        }
        $tlvs[] = TlvEntry::fromInt(88, Helpers::hexToBytes($payerId));
        if ($payerNote !== null) {
            $tlvs[] = TlvEntry::fromInt(89, Helpers::stringToBytes($payerNote));
        }
        if ($invreqPaths !== null) {
            $tlvs[] = TlvEntry::fromInt(90, BlindedPath::encodeMultiple($invreqPaths));
        }
        if ($bip353Name !== null) {
            $tlvs[] = TlvEntry::fromInt(91, $bip353Name->toBytes());
        }

        $tlvs = TlvStream::sortByType($tlvs);

        // Sign
        $sig = Signer::sign($tlvs, $payerPrivateKey, 'invoice_request');
        $tlvs[] = TlvEntry::fromInt(240, Helpers::hexToBytes($sig));
        $tlvs = TlvStream::sortByType($tlvs);

        return self::encodeTlvsToString('lnr', $tlvs);
    }

    /**
     * Encode a BOLT 12 Invoice (lni1...).
     *
     * The invoice is automatically signed using the node's private key.
     *
     * @param string $nodeId 33-byte compressed node public key (hex)
     * @param string $nodePrivateKey 32-byte private key (hex)
     * @param \GMP $createdAt Unix timestamp
     * @param string $paymentHash SHA256 payment hash (hex, 32 bytes)
     * @param \GMP $amountMsat Invoice amount in millisatoshis
     * @param list<BlindedPath> $invoicePaths Blinded paths for payment
     * @param list<BlindedPayInfo> $blindedPayInfo Payment info for each path
     * @param int|null $relativeExpiry Seconds from creation
     * @param string|null $invoiceFeatures Feature bits (hex)
     * @param list<FallbackAddress>|null $fallbacks Fallback addresses
     * @param string|null $invreqMetadata Mirrored invreq_metadata (hex)
     * @param string|null $invreqChain Mirrored invreq_chain (hex)
     * @param \GMP|null $invreqAmountMsat Mirrored invreq_amount
     * @param string|null $invreqFeatures Mirrored invreq_features (hex)
     * @param \GMP|null $invreqQuantity Mirrored invreq_quantity
     * @param string|null $invreqPayerId Mirrored invreq_payer_id (hex)
     * @param string|null $invreqPayerNote Mirrored invreq_payer_note
     * @param list<BlindedPath>|null $invreqPaths Mirrored invreq_paths
     * @param Bip353Name|null $invreqBip353Name Mirrored invreq_bip_353_name
     * @param list<string>|null $offerChains Mirrored offer_chains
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
    public static function encodeInvoice(
        string $nodeId,
        string $nodePrivateKey,
        \GMP $createdAt,
        string $paymentHash,
        \GMP $amountMsat,
        array $invoicePaths,
        array $blindedPayInfo,
        ?int $relativeExpiry = null,
        ?string $invoiceFeatures = null,
        ?array $fallbacks = null,
        ?string $invreqMetadata = null,
        ?string $invreqChain = null,
        ?\GMP $invreqAmountMsat = null,
        ?string $invreqFeatures = null,
        ?\GMP $invreqQuantity = null,
        ?string $invreqPayerId = null,
        ?string $invreqPayerNote = null,
        ?array $invreqPaths = null,
        ?Bip353Name $invreqBip353Name = null,
        ?array $offerChains = null,
        ?string $offerMetadata = null,
        ?string $offerCurrency = null,
        ?\GMP $offerAmountMsat = null,
        ?string $offerDescription = null,
        ?string $offerFeatures = null,
        ?\GMP $offerAbsoluteExpiry = null,
        ?array $offerPaths = null,
        ?string $offerIssuer = null,
        ?\GMP $offerQuantityMax = null,
        ?string $offerIssuerId = null,
    ): string {
        // Validation
        if (strlen($nodeId) !== 66) {
            throw new EncodeException('Invoice must have a valid nodeId (33-byte compressed public key)');
        }
        if (strlen($nodePrivateKey) !== 64) {
            throw new EncodeException('Invoice must have a valid nodePrivateKey (32 bytes)');
        }
        if (strlen($paymentHash) !== 64) {
            throw new EncodeException('Invoice must have a valid paymentHash (32 bytes)');
        }
        if ($invoicePaths === []) {
            throw new EncodeException('Invoice must have at least one invoice path');
        }
        if ($blindedPayInfo === []) {
            throw new EncodeException('Invoice must have at least one blinded pay info entry');
        }
        if (count($invoicePaths) !== count($blindedPayInfo)) {
            throw new EncodeException('Number of invoice_paths and blinded_payinfo must match');
        }

        $tlvs = [];

        // Mirrored invreq fields
        if ($invreqMetadata !== null) {
            $tlvs[] = TlvEntry::fromInt(0, Helpers::hexToBytes($invreqMetadata));
        }

        // Mirrored offer fields
        if ($offerChains !== null) {
            $chainBytes = [];
            foreach ($offerChains as $chain) {
                $chainBytes = Helpers::concatBytes($chainBytes, Helpers::hexToBytes($chain));
            }
            $tlvs[] = TlvEntry::fromInt(2, $chainBytes);
        }
        if ($offerMetadata !== null) {
            $tlvs[] = TlvEntry::fromInt(4, Helpers::hexToBytes($offerMetadata));
        }
        if ($offerCurrency !== null) {
            $tlvs[] = TlvEntry::fromInt(6, Helpers::stringToBytes($offerCurrency));
        }
        if ($offerAmountMsat !== null) {
            $tlvs[] = TlvEntry::fromInt(8, Helpers::encodeTu64($offerAmountMsat));
        }
        if ($offerDescription !== null) {
            $tlvs[] = TlvEntry::fromInt(10, Helpers::stringToBytes($offerDescription));
        }
        if ($offerFeatures !== null) {
            $tlvs[] = TlvEntry::fromInt(12, Helpers::hexToBytes($offerFeatures));
        }
        if ($offerAbsoluteExpiry !== null) {
            $tlvs[] = TlvEntry::fromInt(14, Helpers::encodeTu64($offerAbsoluteExpiry));
        }
        if ($offerPaths !== null) {
            $tlvs[] = TlvEntry::fromInt(16, BlindedPath::encodeMultiple($offerPaths));
        }
        if ($offerIssuer !== null) {
            $tlvs[] = TlvEntry::fromInt(18, Helpers::stringToBytes($offerIssuer));
        }
        if ($offerQuantityMax !== null) {
            $tlvs[] = TlvEntry::fromInt(20, Helpers::encodeTu64($offerQuantityMax));
        }
        if ($offerIssuerId !== null) {
            $tlvs[] = TlvEntry::fromInt(22, Helpers::hexToBytes($offerIssuerId));
        }

        // Invoice request fields
        if ($invreqChain !== null) {
            $tlvs[] = TlvEntry::fromInt(80, Helpers::hexToBytes($invreqChain));
        }
        if ($invreqAmountMsat !== null) {
            $tlvs[] = TlvEntry::fromInt(82, Helpers::encodeTu64($invreqAmountMsat));
        }
        if ($invreqFeatures !== null) {
            $tlvs[] = TlvEntry::fromInt(84, Helpers::hexToBytes($invreqFeatures));
        }
        if ($invreqQuantity !== null) {
            $tlvs[] = TlvEntry::fromInt(86, Helpers::encodeTu64($invreqQuantity));
        }
        if ($invreqPayerId !== null) {
            $tlvs[] = TlvEntry::fromInt(88, Helpers::hexToBytes($invreqPayerId));
        }
        if ($invreqPayerNote !== null) {
            $tlvs[] = TlvEntry::fromInt(89, Helpers::stringToBytes($invreqPayerNote));
        }
        if ($invreqPaths !== null) {
            $tlvs[] = TlvEntry::fromInt(90, BlindedPath::encodeMultiple($invreqPaths));
        }
        if ($invreqBip353Name !== null) {
            $tlvs[] = TlvEntry::fromInt(91, $invreqBip353Name->toBytes());
        }

        // Invoice-specific fields
        $tlvs[] = TlvEntry::fromInt(160, BlindedPath::encodeMultiple($invoicePaths));
        $tlvs[] = TlvEntry::fromInt(162, BlindedPayInfo::encodeMultiple($blindedPayInfo));
        $tlvs[] = TlvEntry::fromInt(164, Helpers::encodeTu64($createdAt));
        if ($relativeExpiry !== null) {
            $tlvs[] = TlvEntry::fromInt(166, Helpers::encodeTu64(gmp_init($relativeExpiry)));
        }
        $tlvs[] = TlvEntry::fromInt(168, Helpers::hexToBytes($paymentHash));
        $tlvs[] = TlvEntry::fromInt(170, Helpers::encodeTu64($amountMsat));
        if ($fallbacks !== null) {
            $tlvs[] = TlvEntry::fromInt(172, FallbackAddress::encodeMultiple($fallbacks));
        }
        if ($invoiceFeatures !== null) {
            $tlvs[] = TlvEntry::fromInt(174, Helpers::hexToBytes($invoiceFeatures));
        }
        $tlvs[] = TlvEntry::fromInt(176, Helpers::hexToBytes($nodeId));

        $tlvs = TlvStream::sortByType($tlvs);

        // Sign
        $sig = Signer::sign($tlvs, $nodePrivateKey, 'invoice');
        $tlvs[] = TlvEntry::fromInt(240, Helpers::hexToBytes($sig));
        $tlvs = TlvStream::sortByType($tlvs);

        return self::encodeTlvsToString('lni', $tlvs);
    }

    /**
     * Encode a BOLT 12 Invoice Error as raw TLV bytes.
     *
     * @param string $error Human-readable error message (required)
     * @param \GMP|null $erroneousField TLV type that caused the error
     * @param string|null $suggestedValue Suggested replacement value (hex)
     * @return list<int> Raw TLV bytes
     */
    public static function encodeInvoiceError(
        string $error,
        ?\GMP $erroneousField = null,
        ?string $suggestedValue = null,
    ): array {
        if ($error === '') {
            throw new EncodeException('Invoice error must have an error message');
        }
        if ($suggestedValue !== null && $erroneousField === null) {
            throw new EncodeException('Invoice error with suggested_value must also set erroneous_field');
        }

        $tlvs = [];

        if ($erroneousField !== null) {
            $tlvs[] = TlvEntry::fromInt(1, Helpers::encodeTu64($erroneousField));
        }
        if ($suggestedValue !== null) {
            $tlvs[] = TlvEntry::fromInt(3, Helpers::hexToBytes($suggestedValue));
        }
        $tlvs[] = TlvEntry::fromInt(5, Helpers::stringToBytes($error));

        $tlvs = TlvStream::sortByType($tlvs);

        return TlvStream::encode($tlvs);
    }

    /**
     * Encode TLV entries to a BOLT 12 bech32 string.
     *
     * @param list<TlvEntry> $tlvs
     */
    private static function encodeTlvsToString(string $hrp, array $tlvs): string
    {
        $encoded = TlvStream::encode($tlvs);
        $fiveBit = Bech32::convertBits($encoded, 8, 5, true);

        return Bech32::encode($hrp, $fiveBit);
    }
}
