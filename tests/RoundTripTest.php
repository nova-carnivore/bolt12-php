<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\BlindedPath;
use Nova\Bitcoin\Bolt12\BlindedPayInfo;
use Nova\Bitcoin\Bolt12\Decoder;
use Nova\Bitcoin\Bolt12\Encoder;
use Nova\Bitcoin\Bolt12\Invoice;
use Nova\Bitcoin\Bolt12\InvoiceRequest;
use Nova\Bitcoin\Bolt12\Offer;
use Nova\Bitcoin\Bolt12\OnionMessageHop;
use Nova\Bitcoin\Bolt12\Signer;
use PHPUnit\Framework\TestCase;

/**
 * End-to-end round-trip tests and the full offer → invoice_request → invoice flow.
 */
final class RoundTripTest extends TestCase
{
    private const string ISSUER_PRIVKEY = 'e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734';
    private const string PAYER_PRIVKEY = 'd7e0c73e08845e3be0bdb48b5dc7a5fc5e3e81ec4a9ae64df9214a9851f6e800';

    private string $issuerPubkey;
    private string $payerPubkey;

    protected function setUp(): void
    {
        $this->issuerPubkey = Signer::getPublicKey(self::ISSUER_PRIVKEY);
        $this->payerPubkey = Signer::getPublicKey(self::PAYER_PRIVKEY);
    }

    public function testOfferRoundTrip(): void
    {
        $original = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Round-trip offer',
            amountMsat: gmp_init(100000),
            issuer: 'TestShop',
        );

        $decoded = Decoder::decode($original);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('Round-trip offer', $decoded->description);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $decoded->amountMsat));
        self::assertSame('TestShop', $decoded->issuer);
        self::assertSame($this->issuerPubkey, $decoded->issuerId);
    }

    public function testInvoiceRequestRoundTrip(): void
    {
        $metadata = str_repeat('ab', 32);

        $original = Encoder::encodeInvoiceRequest(
            invreqMetadata: $metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            amountMsat: gmp_init(250000),
            payerNote: 'Please ship to my address',
            offerDescription: 'Widget',
            offerIssuerId: $this->issuerPubkey,
            offerAmountMsat: gmp_init(100000),
        );

        $decoded = Decoder::decode($original);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);
        self::assertSame($metadata, $decoded->invreqMetadata);
        self::assertSame($this->payerPubkey, $decoded->payerId);
        self::assertSame(0, gmp_cmp(gmp_init(250000), $decoded->amountMsat));
        self::assertSame('Please ship to my address', $decoded->payerNote);
        self::assertSame('Widget', $decoded->offerDescription);
        self::assertTrue(Signer::verifyInvoiceRequest($decoded));
    }

    public function testInvoiceRoundTrip(): void
    {
        $paymentHash = hash('sha256', 'test_preimage');
        $blindedPath = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->payerPubkey, str_repeat('cd', 16))],
        );
        $payInfo = new BlindedPayInfo(
            feeBaseMsat: 1000,
            feeProportionalMillionths: 100,
            cltvExpiryDelta: 144,
            htlcMinimumMsat: gmp_init(1000),
            htlcMaximumMsat: gmp_init(1000000000),
        );

        $original = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $paymentHash,
            amountMsat: gmp_init(100000),
            invoicePaths: [$blindedPath],
            blindedPayInfo: [$payInfo],
            relativeExpiry: 3600,
            offerDescription: 'Coffee',
            offerIssuerId: $this->issuerPubkey,
        );

        $decoded = Decoder::decode($original);
        self::assertInstanceOf(Invoice::class, $decoded);
        self::assertSame(0, gmp_cmp(gmp_init(1700000000), $decoded->createdAt));
        self::assertSame($paymentHash, $decoded->paymentHash);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $decoded->amountMsat));
        self::assertSame($this->issuerPubkey, $decoded->nodeId);
        self::assertSame(3600, $decoded->relativeExpiry);
        self::assertSame('Coffee', $decoded->offerDescription);
        self::assertTrue(Signer::verifyInvoice($decoded));
    }

    public function testFullPaymentFlow(): void
    {
        // Step 1: Merchant creates an offer
        $offerStr = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Buy a coffee',
            amountMsat: gmp_init(100000),
            issuer: 'CoffeeShop',
        );

        $offer = Decoder::decode($offerStr);
        self::assertInstanceOf(Offer::class, $offer);
        self::assertSame('Buy a coffee', $offer->description);

        // Step 2: Payer creates invoice request
        $invreqStr = Encoder::encodeInvoiceRequest(
            invreqMetadata: str_repeat('ab', 32),
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: $offer->description,
            offerIssuerId: $offer->issuerId,
            offerAmountMsat: $offer->amountMsat,
            offerIssuer: $offer->issuer,
        );

        $invreq = Decoder::decode($invreqStr);
        self::assertInstanceOf(InvoiceRequest::class, $invreq);
        self::assertSame('Buy a coffee', $invreq->offerDescription);
        self::assertTrue(Signer::verifyInvoiceRequest($invreq));

        // Step 3: Merchant creates invoice
        $paymentHash = hash('sha256', 'secret_preimage');
        $blindedPath = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->issuerPubkey, str_repeat('ee', 32))],
        );
        $payInfo = new BlindedPayInfo(
            feeBaseMsat: 1000,
            feeProportionalMillionths: 100,
            cltvExpiryDelta: 144,
            htlcMinimumMsat: gmp_init(1000),
            htlcMaximumMsat: gmp_init(1000000000),
        );

        $invoiceStr = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $paymentHash,
            amountMsat: $offer->amountMsat ?? gmp_init(0),
            invoicePaths: [$blindedPath],
            blindedPayInfo: [$payInfo],
            invreqMetadata: $invreq->invreqMetadata,
            invreqPayerId: $invreq->payerId,
            offerDescription: $offer->description,
            offerIssuerId: $offer->issuerId,
            offerAmountMsat: $offer->amountMsat,
            offerIssuer: $offer->issuer,
        );

        $invoice = Decoder::decode($invoiceStr);
        self::assertInstanceOf(Invoice::class, $invoice);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $invoice->amountMsat));
        self::assertTrue(Signer::verifyInvoice($invoice));
    }

    public function testMultipleBlindedPathsRoundTrip(): void
    {
        $path1 = new BlindedPath(
            $this->issuerPubkey,
            [
                new OnionMessageHop($this->payerPubkey, str_repeat('aa', 8)),
                new OnionMessageHop($this->issuerPubkey, str_repeat('bb', 16)),
            ],
        );
        $path2 = new BlindedPath(
            $this->payerPubkey,
            [new OnionMessageHop($this->issuerPubkey, str_repeat('cc', 12))],
        );

        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Multi-path offer',
            paths: [$path1, $path2],
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertNotNull($decoded->paths);
        self::assertCount(2, $decoded->paths);
        self::assertCount(2, $decoded->paths[0]->hops);
        self::assertCount(1, $decoded->paths[1]->hops);
    }

    public function testInvoiceErrorRoundTrip(): void
    {
        $bytes = Encoder::encodeInvoiceError(
            error: 'Amount mismatch: expected 250000 msat',
            erroneousField: gmp_init(170),
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame('Amount mismatch: expected 250000 msat', $decoded->error);
        self::assertSame(0, gmp_cmp(gmp_init(170), $decoded->erroneousField));
    }
}
