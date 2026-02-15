<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

use Nova\Bitcoin\Bolt12\Exception\DecodeException;

/**
 * BOLT 12 message decoder.
 *
 * Decodes offers (lno), invoice requests (lnr), and invoices (lni)
 * from their bech32-encoded string representation (without checksum).
 * Also decodes invoice errors from raw TLV bytes.
 */
final class Decoder
{
    /**
     * Decode a BOLT 12 string (auto-detect type by prefix).
     *
     * @return Offer|InvoiceRequest|Invoice
     * @throws DecodeException
     */
    public static function decode(string $bolt12String): Offer|InvoiceRequest|Invoice
    {
        $decoded = Bech32::decode($bolt12String);
        $hrp = $decoded['hrp'];
        $data = $decoded['data'];

        $tlvBytes = Bech32::convertBits($data, 5, 8, false);
        $tlvEntries = TlvStream::decode($tlvBytes);

        return match ($hrp) {
            'lno' => self::decodeOffer($tlvEntries),
            'lnr' => self::decodeInvoiceRequest($tlvEntries),
            'lni' => self::decodeInvoice($tlvEntries),
            default => throw new DecodeException(sprintf('Unknown BOLT 12 HRP: %s', $hrp)),
        };
    }

    /**
     * Decode a BOLT 12 Invoice Error from raw TLV bytes.
     *
     * @param list<int> $bytes Raw TLV-encoded bytes
     * @throws DecodeException
     */
    public static function decodeInvoiceError(array $bytes): InvoiceError
    {
        if ($bytes === []) {
            $tlvEntries = [];
        } else {
            $tlvEntries = TlvStream::decode($bytes);
        }

        $error = '';
        $erroneousField = null;
        $suggestedValue = null;

        foreach ($tlvEntries as $entry) {
            $type = gmp_intval($entry->type);
            match ($type) {
                1 => $erroneousField = Helpers::decodeTu64($entry->value),
                3 => $suggestedValue = Helpers::bytesToHex($entry->value),
                5 => $error = Helpers::bytesToString($entry->value),
                default => null,
            };
        }

        if ($error === '') {
            throw new DecodeException('Invoice error must have an error message (TLV type 5)');
        }

        if ($suggestedValue !== null && $erroneousField === null) {
            throw new DecodeException('Invoice error has suggested_value without erroneous_field');
        }

        return new InvoiceError(
            error: $error,
            tlvs: $tlvEntries,
            erroneousField: $erroneousField,
            suggestedValue: $suggestedValue,
        );
    }

    /**
     * Decode TLV entries into an Offer.
     *
     * @param list<TlvEntry> $entries
     */
    private static function decodeOffer(array $entries): Offer
    {
        $chains = null;
        $metadata = null;
        $currency = null;
        $amountMsat = null;
        $description = null;
        $features = null;
        $absoluteExpiry = null;
        $paths = null;
        $issuer = null;
        $quantityMax = null;
        $issuerId = null;
        $signature = null;

        foreach ($entries as $entry) {
            $type = gmp_intval($entry->type);
            match ($type) {
                2 => $chains = self::decodeChains($entry->value),
                4 => $metadata = Helpers::bytesToHex($entry->value),
                6 => $currency = Helpers::bytesToString($entry->value),
                8 => $amountMsat = Helpers::decodeTu64($entry->value),
                10 => $description = Helpers::bytesToString($entry->value),
                12 => $features = Helpers::bytesToHex($entry->value),
                14 => $absoluteExpiry = Helpers::decodeTu64($entry->value),
                16 => $paths = BlindedPath::decodeMultiple($entry->value),
                18 => $issuer = Helpers::bytesToString($entry->value),
                20 => $quantityMax = Helpers::decodeTu64($entry->value),
                22 => $issuerId = Helpers::bytesToHex($entry->value),
                240 => $signature = Helpers::bytesToHex($entry->value),
                default => null,
            };
        }

        // Validation per spec
        if ($amountMsat !== null && $description === null) {
            throw new DecodeException('Offer with amount must have a description');
        }
        if ($currency !== null && $amountMsat === null) {
            throw new DecodeException('Offer with currency must have an amount');
        }

        return new Offer(
            tlvs: $entries,
            chains: $chains,
            metadata: $metadata,
            currency: $currency,
            amountMsat: $amountMsat,
            description: $description,
            features: $features,
            absoluteExpiry: $absoluteExpiry,
            paths: $paths,
            issuer: $issuer,
            quantityMax: $quantityMax,
            issuerId: $issuerId,
            signature: $signature,
        );
    }

    /**
     * Decode TLV entries into an InvoiceRequest.
     *
     * @param list<TlvEntry> $entries
     */
    private static function decodeInvoiceRequest(array $entries): InvoiceRequest
    {
        $invreqMetadata = '';
        $payerId = '';
        $signature = '';
        $amountMsat = null;
        $quantity = null;
        $payerNote = null;
        $invreqPaths = null;
        $invreqChain = null;
        $invreqFeatures = null;
        $bip353Name = null;
        $offerChains = null;
        $offerMetadata = null;
        $offerCurrency = null;
        $offerAmountMsat = null;
        $offerDescription = null;
        $offerFeatures = null;
        $offerAbsoluteExpiry = null;
        $offerPaths = null;
        $offerIssuer = null;
        $offerQuantityMax = null;
        $offerIssuerId = null;

        foreach ($entries as $entry) {
            $type = gmp_intval($entry->type);
            match ($type) {
                0 => $invreqMetadata = Helpers::bytesToHex($entry->value),
                2 => $offerChains = self::decodeChains($entry->value),
                4 => $offerMetadata = Helpers::bytesToHex($entry->value),
                6 => $offerCurrency = Helpers::bytesToString($entry->value),
                8 => $offerAmountMsat = Helpers::decodeTu64($entry->value),
                10 => $offerDescription = Helpers::bytesToString($entry->value),
                12 => $offerFeatures = Helpers::bytesToHex($entry->value),
                14 => $offerAbsoluteExpiry = Helpers::decodeTu64($entry->value),
                16 => $offerPaths = BlindedPath::decodeMultiple($entry->value),
                18 => $offerIssuer = Helpers::bytesToString($entry->value),
                20 => $offerQuantityMax = Helpers::decodeTu64($entry->value),
                22 => $offerIssuerId = Helpers::bytesToHex($entry->value),
                80 => $invreqChain = Helpers::bytesToHex($entry->value),
                82 => $amountMsat = Helpers::decodeTu64($entry->value),
                84 => $invreqFeatures = Helpers::bytesToHex($entry->value),
                86 => $quantity = Helpers::decodeTu64($entry->value),
                88 => $payerId = Helpers::bytesToHex($entry->value),
                89 => $payerNote = Helpers::bytesToString($entry->value),
                90 => $invreqPaths = BlindedPath::decodeMultiple($entry->value),
                91 => $bip353Name = Bip353Name::fromBytes($entry->value),
                240 => $signature = Helpers::bytesToHex($entry->value),
                default => null,
            };
        }

        // Validation per spec
        if ($invreqMetadata === '') {
            throw new DecodeException('Invoice request must have invreq_metadata');
        }
        if ($payerId === '' || strlen($payerId) !== 66) {
            throw new DecodeException('Invoice request must have a valid invreq_payer_id (33 bytes)');
        }
        if ($signature === '' || strlen($signature) !== 128) {
            throw new DecodeException('Invoice request must have a valid signature (64 bytes)');
        }

        return new InvoiceRequest(
            tlvs: $entries,
            invreqMetadata: $invreqMetadata,
            payerId: $payerId,
            signature: $signature,
            amountMsat: $amountMsat,
            quantity: $quantity,
            payerNote: $payerNote,
            invreqPaths: $invreqPaths,
            invreqChain: $invreqChain,
            invreqFeatures: $invreqFeatures,
            bip353Name: $bip353Name,
            offerChains: $offerChains,
            offerMetadata: $offerMetadata,
            offerCurrency: $offerCurrency,
            offerAmountMsat: $offerAmountMsat,
            offerDescription: $offerDescription,
            offerFeatures: $offerFeatures,
            offerAbsoluteExpiry: $offerAbsoluteExpiry,
            offerPaths: $offerPaths,
            offerIssuer: $offerIssuer,
            offerQuantityMax: $offerQuantityMax,
            offerIssuerId: $offerIssuerId,
        );
    }

    /**
     * Decode TLV entries into an Invoice.
     *
     * @param list<TlvEntry> $entries
     */
    private static function decodeInvoice(array $entries): Invoice
    {
        $invoicePaths = [];
        $blindedPayInfo = [];
        $createdAt = gmp_init(0);
        $paymentHash = '';
        $amountMsat = gmp_init(0);
        $nodeId = '';
        $signature = '';
        $relativeExpiry = null;
        $fallbacks = null;
        $invoiceFeatures = null;
        $invreqMetadata = null;
        $invreqChain = null;
        $invreqAmountMsat = null;
        $invreqFeatures = null;
        $invreqQuantity = null;
        $invreqPayerId = null;
        $invreqPayerNote = null;
        $invreqPaths = null;
        $invreqBip353Name = null;
        $offerChains = null;
        $offerMetadata = null;
        $offerCurrency = null;
        $offerAmountMsat = null;
        $offerDescription = null;
        $offerFeatures = null;
        $offerAbsoluteExpiry = null;
        $offerPaths = null;
        $offerIssuer = null;
        $offerQuantityMax = null;
        $offerIssuerId = null;

        foreach ($entries as $entry) {
            $type = gmp_intval($entry->type);
            match ($type) {
                0 => $invreqMetadata = Helpers::bytesToHex($entry->value),
                2 => $offerChains = self::decodeChains($entry->value),
                4 => $offerMetadata = Helpers::bytesToHex($entry->value),
                6 => $offerCurrency = Helpers::bytesToString($entry->value),
                8 => $offerAmountMsat = Helpers::decodeTu64($entry->value),
                10 => $offerDescription = Helpers::bytesToString($entry->value),
                12 => $offerFeatures = Helpers::bytesToHex($entry->value),
                14 => $offerAbsoluteExpiry = Helpers::decodeTu64($entry->value),
                16 => $offerPaths = BlindedPath::decodeMultiple($entry->value),
                18 => $offerIssuer = Helpers::bytesToString($entry->value),
                20 => $offerQuantityMax = Helpers::decodeTu64($entry->value),
                22 => $offerIssuerId = Helpers::bytesToHex($entry->value),
                80 => $invreqChain = Helpers::bytesToHex($entry->value),
                82 => $invreqAmountMsat = Helpers::decodeTu64($entry->value),
                84 => $invreqFeatures = Helpers::bytesToHex($entry->value),
                86 => $invreqQuantity = Helpers::decodeTu64($entry->value),
                88 => $invreqPayerId = Helpers::bytesToHex($entry->value),
                89 => $invreqPayerNote = Helpers::bytesToString($entry->value),
                90 => $invreqPaths = BlindedPath::decodeMultiple($entry->value),
                91 => $invreqBip353Name = Bip353Name::fromBytes($entry->value),
                160 => $invoicePaths = BlindedPath::decodeMultiple($entry->value),
                162 => $blindedPayInfo = BlindedPayInfo::decodeMultiple($entry->value),
                164 => $createdAt = Helpers::decodeTu64($entry->value),
                166 => $relativeExpiry = gmp_intval(Helpers::decodeTu64($entry->value)),
                168 => $paymentHash = Helpers::bytesToHex($entry->value),
                170 => $amountMsat = Helpers::decodeTu64($entry->value),
                172 => $fallbacks = FallbackAddress::decodeMultiple($entry->value),
                174 => $invoiceFeatures = Helpers::bytesToHex($entry->value),
                176 => $nodeId = Helpers::bytesToHex($entry->value),
                240 => $signature = Helpers::bytesToHex($entry->value),
                default => null,
            };
        }

        // Validation per spec
        if (gmp_cmp($createdAt, 0) === 0) {
            throw new DecodeException('Invoice must have invoice_created_at');
        }
        if ($paymentHash === '' || strlen($paymentHash) !== 64) {
            throw new DecodeException('Invoice must have a valid invoice_payment_hash (32 bytes)');
        }
        if ($nodeId === '' || strlen($nodeId) !== 66) {
            throw new DecodeException('Invoice must have a valid invoice_node_id (33 bytes)');
        }
        if ($signature === '' || strlen($signature) !== 128) {
            throw new DecodeException('Invoice must have a valid signature (64 bytes)');
        }
        if ($invoicePaths === []) {
            throw new DecodeException('Invoice must have invoice_paths');
        }
        if ($blindedPayInfo === []) {
            throw new DecodeException('Invoice must have invoice_blindedpay');
        }
        if (count($invoicePaths) !== count($blindedPayInfo)) {
            throw new DecodeException('Number of invoice_paths and blinded_payinfo must match');
        }

        return new Invoice(
            tlvs: $entries,
            invoicePaths: $invoicePaths,
            blindedPayInfo: $blindedPayInfo,
            createdAt: $createdAt,
            paymentHash: $paymentHash,
            amountMsat: $amountMsat,
            nodeId: $nodeId,
            signature: $signature,
            relativeExpiry: $relativeExpiry,
            fallbacks: $fallbacks,
            invoiceFeatures: $invoiceFeatures,
            invreqMetadata: $invreqMetadata,
            invreqChain: $invreqChain,
            invreqAmountMsat: $invreqAmountMsat,
            invreqFeatures: $invreqFeatures,
            invreqQuantity: $invreqQuantity,
            invreqPayerId: $invreqPayerId,
            invreqPayerNote: $invreqPayerNote,
            invreqPaths: $invreqPaths,
            invreqBip353Name: $invreqBip353Name,
            offerChains: $offerChains,
            offerMetadata: $offerMetadata,
            offerCurrency: $offerCurrency,
            offerAmountMsat: $offerAmountMsat,
            offerDescription: $offerDescription,
            offerFeatures: $offerFeatures,
            offerAbsoluteExpiry: $offerAbsoluteExpiry,
            offerPaths: $offerPaths,
            offerIssuer: $offerIssuer,
            offerQuantityMax: $offerQuantityMax,
            offerIssuerId: $offerIssuerId,
        );
    }

    /**
     * Decode chain hashes (concatenated 32-byte hashes).
     *
     * @param list<int> $bytes
     * @return list<string> Array of hex chain hashes
     */
    private static function decodeChains(array $bytes): array
    {
        $chains = [];
        for ($i = 0; $i + 32 <= count($bytes); $i += 32) {
            $chains[] = Helpers::bytesToHex(array_slice($bytes, $i, 32));
        }

        return $chains;
    }
}
