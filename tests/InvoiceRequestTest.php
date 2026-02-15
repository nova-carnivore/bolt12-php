<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\Bip353Name;
use Nova\Bitcoin\Bolt12\Decoder;
use Nova\Bitcoin\Bolt12\Encoder;
use Nova\Bitcoin\Bolt12\InvoiceRequest;
use Nova\Bitcoin\Bolt12\Signer;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BOLT 12 Invoice Request encoding/decoding.
 */
final class InvoiceRequestTest extends TestCase
{
    private const string ISSUER_PRIVKEY = 'e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734';
    private const string PAYER_PRIVKEY = 'd7e0c73e08845e3be0bdb48b5dc7a5fc5e3e81ec4a9ae64df9214a9851f6e800';

    private string $issuerPubkey;
    private string $payerPubkey;
    private string $metadata;

    protected function setUp(): void
    {
        $this->issuerPubkey = Signer::getPublicKey(self::ISSUER_PRIVKEY);
        $this->payerPubkey = Signer::getPublicKey(self::PAYER_PRIVKEY);
        // Deterministic pseudo-random metadata
        $this->metadata = str_repeat('ab', 32);
    }

    public function testEncodeDecodeBasicInvoiceRequest(): void
    {
        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $this->metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'Test offer',
            offerIssuerId: $this->issuerPubkey,
        );

        self::assertStringStartsWith('lnr1', $encoded);

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);
        self::assertSame($this->metadata, $decoded->invreqMetadata);
        self::assertSame($this->payerPubkey, $decoded->payerId);
        self::assertSame('Test offer', $decoded->offerDescription);
        self::assertSame($this->issuerPubkey, $decoded->offerIssuerId);
        self::assertSame(128, strlen($decoded->signature));
    }

    public function testEncodeDecodeWithAmountAndNote(): void
    {
        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $this->metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            amountMsat: gmp_init(250000),
            payerNote: 'For 2 coffees please',
            offerDescription: 'Coffee shop',
            offerIssuerId: $this->issuerPubkey,
            offerAmountMsat: gmp_init(100000),
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);
        self::assertSame(0, gmp_cmp(gmp_init(250000), $decoded->amountMsat));
        self::assertSame('For 2 coffees please', $decoded->payerNote);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $decoded->offerAmountMsat));
    }

    public function testEncodeDecodeWithBip353Name(): void
    {
        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $this->metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'Donation',
            offerIssuerId: $this->issuerPubkey,
            bip353Name: new Bip353Name('satoshi', 'bitcoin.org'),
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);
        self::assertNotNull($decoded->bip353Name);
        self::assertSame('satoshi', $decoded->bip353Name->name);
        self::assertSame('bitcoin.org', $decoded->bip353Name->domain);
    }

    public function testEncodeDecodeWithQuantity(): void
    {
        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $this->metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            quantity: gmp_init(3),
            offerDescription: 'Widget',
            offerIssuerId: $this->issuerPubkey,
            offerQuantityMax: gmp_init(10),
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);
        self::assertSame(0, gmp_cmp(gmp_init(3), $decoded->quantity));
        self::assertSame(0, gmp_cmp(gmp_init(10), $decoded->offerQuantityMax));
    }

    public function testSignatureIsValid(): void
    {
        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $this->metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'Sig test',
            offerIssuerId: $this->issuerPubkey,
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);

        $valid = Signer::verifyInvoiceRequest($decoded);
        self::assertTrue($valid, 'Invoice request signature should be valid');
    }

    public function testBip353ValidCharacters(): void
    {
        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $this->metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'BIP-353 chars',
            offerIssuerId: $this->issuerPubkey,
            bip353Name: new Bip353Name('my-user_name.123', 'sub.domain-test.com'),
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);
        self::assertSame('my-user_name.123', $decoded->bip353Name?->name);
        self::assertSame('sub.domain-test.com', $decoded->bip353Name?->domain);
    }
}
