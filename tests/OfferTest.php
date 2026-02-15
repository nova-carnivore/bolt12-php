<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\BlindedPath;
use Nova\Bitcoin\Bolt12\Decoder;
use Nova\Bitcoin\Bolt12\Encoder;
use Nova\Bitcoin\Bolt12\Exception\EncodeException;
use Nova\Bitcoin\Bolt12\Offer;
use Nova\Bitcoin\Bolt12\OnionMessageHop;
use Nova\Bitcoin\Bolt12\Signer;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BOLT 12 Offer encoding/decoding.
 */
final class OfferTest extends TestCase
{
    private const string ISSUER_PRIVKEY = 'e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734';
    private string $issuerPubkey;

    protected function setUp(): void
    {
        $this->issuerPubkey = Signer::getPublicKey(self::ISSUER_PRIVKEY);
    }

    public function testEncodeDecodeMinimalOffer(): void
    {
        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Test offer',
        );

        self::assertStringStartsWith('lno1', $encoded);

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('Test offer', $decoded->description);
        self::assertSame($this->issuerPubkey, $decoded->issuerId);
    }

    public function testEncodeDecodeOfferWithAmount(): void
    {
        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Coffee',
            amountMsat: gmp_init(100000),
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame(0, gmp_cmp(gmp_init(100000), $decoded->amountMsat));
        self::assertSame('Coffee', $decoded->description);
    }

    public function testEncodeDecodeOfferWithCurrency(): void
    {
        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Widget',
            amountMsat: gmp_init(500),
            currency: 'USD',
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('USD', $decoded->currency);
        self::assertSame(0, gmp_cmp(gmp_init(500), $decoded->amountMsat));
    }

    public function testEncodeDecodeOfferWithAllFields(): void
    {
        $chainHash = '6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000';
        $metadata = str_repeat('ab', 16);
        $path = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->issuerPubkey, str_repeat('cd', 16))],
        );

        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Full offer',
            amountMsat: gmp_init(50000),
            currency: 'btc',
            chains: [$chainHash],
            metadata: $metadata,
            absoluteExpiry: gmp_init(1700000000),
            paths: [$path],
            issuer: 'TestMerchant',
            quantityMax: gmp_init(100),
            features: '01',
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('Full offer', $decoded->description);
        self::assertSame(0, gmp_cmp(gmp_init(50000), $decoded->amountMsat));
        self::assertSame('btc', $decoded->currency);
        self::assertNotNull($decoded->chains);
        self::assertCount(1, $decoded->chains);
        self::assertSame($chainHash, $decoded->chains[0]);
        self::assertSame($metadata, $decoded->metadata);
        self::assertSame(0, gmp_cmp(gmp_init(1700000000), $decoded->absoluteExpiry));
        self::assertSame('TestMerchant', $decoded->issuer);
        self::assertSame(0, gmp_cmp(gmp_init(100), $decoded->quantityMax));
        self::assertSame('01', $decoded->features);
        self::assertNotNull($decoded->paths);
        self::assertCount(1, $decoded->paths);
        self::assertSame($this->issuerPubkey, $decoded->paths[0]->blindingPubkey);
        self::assertCount(1, $decoded->paths[0]->hops);
    }

    public function testRejectOfferWithAmountButNoDescription(): void
    {
        $this->expectException(EncodeException::class);
        $this->expectExceptionMessage('Offer with amount must have a description');

        Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            amountMsat: gmp_init(1000),
        );
    }

    public function testRejectOfferWithCurrencyButNoAmount(): void
    {
        $this->expectException(EncodeException::class);
        $this->expectExceptionMessage('Offer with currency must have an amount');

        Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'test',
            currency: 'USD',
        );
    }

    public function testRejectOfferWithoutIssuerIdOrPaths(): void
    {
        $this->expectException(EncodeException::class);
        $this->expectExceptionMessage('Offer must have either issuerId or paths');

        Encoder::encodeOffer(description: 'no issuer');
    }

    public function testOfferWithPathsButNoIssuerId(): void
    {
        $path = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->issuerPubkey, str_repeat('00', 8))],
        );

        $encoded = Encoder::encodeOffer(
            paths: [$path],
            description: 'path-only offer',
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('path-only offer', $decoded->description);
        self::assertNotNull($decoded->paths);
        self::assertCount(1, $decoded->paths);
        self::assertNull($decoded->issuerId);
    }

    public function testOfferIsExpired(): void
    {
        $offer = new Offer(
            tlvs: [],
            absoluteExpiry: gmp_init(1000000000), // Way in the past
        );
        self::assertTrue($offer->isExpired());

        $offer2 = new Offer(
            tlvs: [],
            absoluteExpiry: gmp_init(4000000000), // Way in the future
        );
        self::assertFalse($offer2->isExpired());

        $offer3 = new Offer(tlvs: []);
        self::assertFalse($offer3->isExpired());
    }

    public function testOfferDescriptionOnlyNoAmount(): void
    {
        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'Donation jar',
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('Donation jar', $decoded->description);
        self::assertNull($decoded->amountMsat);
    }

    public function testOfferUtf8Description(): void
    {
        $encoded = Encoder::encodeOffer(
            issuerId: $this->issuerPubkey,
            description: 'ナンセンス ☕ café',
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(Offer::class, $decoded);
        self::assertSame('ナンセンス ☕ café', $decoded->description);
    }
}
