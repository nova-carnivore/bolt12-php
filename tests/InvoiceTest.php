<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\BlindedPath;
use Nova\Bitcoin\Bolt12\BlindedPayInfo;
use Nova\Bitcoin\Bolt12\Decoder;
use Nova\Bitcoin\Bolt12\Encoder;
use Nova\Bitcoin\Bolt12\Exception\EncodeException;
use Nova\Bitcoin\Bolt12\Invoice;
use Nova\Bitcoin\Bolt12\OnionMessageHop;
use Nova\Bitcoin\Bolt12\Signer;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BOLT 12 Invoice encoding/decoding.
 */
final class InvoiceTest extends TestCase
{
    private const string ISSUER_PRIVKEY = 'e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734';
    private const string PAYER_PRIVKEY = 'd7e0c73e08845e3be0bdb48b5dc7a5fc5e3e81ec4a9ae64df9214a9851f6e800';

    private string $issuerPubkey;
    private string $payerPubkey;
    private string $paymentHash;
    private BlindedPath $blindedPath;
    private BlindedPayInfo $payInfo;

    protected function setUp(): void
    {
        $this->issuerPubkey = Signer::getPublicKey(self::ISSUER_PRIVKEY);
        $this->payerPubkey = Signer::getPublicKey(self::PAYER_PRIVKEY);
        $this->paymentHash = hash('sha256', 'test_preimage');
        $this->blindedPath = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->payerPubkey, str_repeat('cd', 16))],
        );
        $this->payInfo = new BlindedPayInfo(
            feeBaseMsat: 1000,
            feeProportionalMillionths: 100,
            cltvExpiryDelta: 144,
            htlcMinimumMsat: gmp_init(1000),
            htlcMaximumMsat: gmp_init(1000000000),
        );
    }

    public function testEncodeDecodeBasicInvoice(): void
    {
        $encoded = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $this->paymentHash,
            amountMsat: gmp_init(100000),
            invoicePaths: [$this->blindedPath],
            blindedPayInfo: [$this->payInfo],
            offerDescription: 'Invoice test',
            offerIssuerId: $this->issuerPubkey,
        );

        self::assertStringStartsWith('lni1', $encoded);

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Invoice::class, $decoded);
        self::assertSame(0, gmp_cmp(gmp_init(1700000000), $decoded->createdAt));
        self::assertSame($this->paymentHash, $decoded->paymentHash);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $decoded->amountMsat));
        self::assertSame($this->issuerPubkey, $decoded->nodeId);
        self::assertSame(128, strlen($decoded->signature));
        self::assertCount(1, $decoded->invoicePaths);
        self::assertCount(1, $decoded->blindedPayInfo);
    }

    public function testEncodeDecodeWithRelativeExpiry(): void
    {
        $encoded = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $this->paymentHash,
            amountMsat: gmp_init(50000),
            invoicePaths: [$this->blindedPath],
            blindedPayInfo: [$this->payInfo],
            relativeExpiry: 3600,
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Invoice::class, $decoded);
        self::assertSame(3600, $decoded->relativeExpiry);
    }

    public function testEncodeDecodeWithMirroredFields(): void
    {
        $invreqMetadata = str_repeat('ab', 32);

        $encoded = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $this->paymentHash,
            amountMsat: gmp_init(200000),
            invoicePaths: [$this->blindedPath],
            blindedPayInfo: [$this->payInfo],
            invreqMetadata: $invreqMetadata,
            invreqPayerId: $this->payerPubkey,
            invreqPayerNote: 'Thanks!',
            offerDescription: 'Coffee',
            offerIssuerId: $this->issuerPubkey,
            offerAmountMsat: gmp_init(100000),
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Invoice::class, $decoded);
        self::assertSame($invreqMetadata, $decoded->invreqMetadata);
        self::assertSame($this->payerPubkey, $decoded->invreqPayerId);
        self::assertSame('Thanks!', $decoded->invreqPayerNote);
        self::assertSame('Coffee', $decoded->offerDescription);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $decoded->offerAmountMsat));
    }

    public function testBlindedPayInfoRoundTrip(): void
    {
        $payInfoFull = new BlindedPayInfo(
            feeBaseMsat: 5000,
            feeProportionalMillionths: 250,
            cltvExpiryDelta: 288,
            htlcMinimumMsat: gmp_init(2000),
            htlcMaximumMsat: gmp_init(5000000000),
            features: '0200',
        );

        $encoded = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $this->paymentHash,
            amountMsat: gmp_init(100000),
            invoicePaths: [$this->blindedPath],
            blindedPayInfo: [$payInfoFull],
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Invoice::class, $decoded);
        $decodedPayInfo = $decoded->blindedPayInfo[0];
        self::assertSame(5000, $decodedPayInfo->feeBaseMsat);
        self::assertSame(250, $decodedPayInfo->feeProportionalMillionths);
        self::assertSame(288, $decodedPayInfo->cltvExpiryDelta);
        self::assertSame(0, gmp_cmp(gmp_init(2000), $decodedPayInfo->htlcMinimumMsat));
        self::assertSame(0, gmp_cmp(gmp_init(5000000000), $decodedPayInfo->htlcMaximumMsat));
        self::assertSame('0200', $decodedPayInfo->features);
    }

    public function testSignatureIsValid(): void
    {
        $encoded = Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $this->paymentHash,
            amountMsat: gmp_init(100000),
            invoicePaths: [$this->blindedPath],
            blindedPayInfo: [$this->payInfo],
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Invoice::class, $decoded);

        $valid = Signer::verifyInvoice($decoded);
        self::assertTrue($valid, 'Invoice signature should be valid');
    }

    public function testRejectMismatchedPathsAndPayinfo(): void
    {
        $this->expectException(EncodeException::class);
        $this->expectExceptionMessage('Number of invoice_paths and blinded_payinfo must match');

        Encoder::encodeInvoice(
            nodeId: $this->issuerPubkey,
            nodePrivateKey: self::ISSUER_PRIVKEY,
            createdAt: gmp_init(1700000000),
            paymentHash: $this->paymentHash,
            amountMsat: gmp_init(100000),
            invoicePaths: [$this->blindedPath, $this->blindedPath],
            blindedPayInfo: [$this->payInfo],
        );
    }

    public function testInvoiceIsExpired(): void
    {
        $invoice = new Invoice(
            tlvs: [],
            invoicePaths: [],
            blindedPayInfo: [],
            createdAt: gmp_init(1000000000), // Way in the past
            paymentHash: str_repeat('00', 32),
            amountMsat: gmp_init(0),
            nodeId: str_repeat('00', 33),
            signature: str_repeat('00', 64),
            relativeExpiry: 7200,
        );
        self::assertTrue($invoice->isExpired());
    }

    public function testInvoiceNotExpired(): void
    {
        $invoice = new Invoice(
            tlvs: [],
            invoicePaths: [],
            blindedPayInfo: [],
            createdAt: gmp_init(time() + 3600),
            paymentHash: str_repeat('00', 32),
            amountMsat: gmp_init(0),
            nodeId: str_repeat('00', 33),
            signature: str_repeat('00', 64),
        );
        self::assertFalse($invoice->isExpired());
    }
}
