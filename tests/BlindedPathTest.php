<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\BlindedPath;
use Nova\Bitcoin\Bolt12\BlindedPayInfo;
use Nova\Bitcoin\Bolt12\FallbackAddress;
use Nova\Bitcoin\Bolt12\OnionMessageHop;
use Nova\Bitcoin\Bolt12\Signer;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BlindedPath, BlindedPayInfo, and FallbackAddress encoding/decoding.
 */
final class BlindedPathTest extends TestCase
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

    public function testSinglePathSingleHop(): void
    {
        $path = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->payerPubkey, str_repeat('ab', 16))],
        );

        $bytes = $path->toBytes();
        $decoded = BlindedPath::decodeMultiple($bytes);

        self::assertCount(1, $decoded);
        self::assertSame($this->issuerPubkey, $decoded[0]->blindingPubkey);
        self::assertCount(1, $decoded[0]->hops);
        self::assertSame($this->payerPubkey, $decoded[0]->hops[0]->nodeId);
        self::assertSame(str_repeat('ab', 16), $decoded[0]->hops[0]->encryptedData);
    }

    public function testSinglePathMultipleHops(): void
    {
        $path = new BlindedPath(
            $this->issuerPubkey,
            [
                new OnionMessageHop($this->payerPubkey, str_repeat('aa', 8)),
                new OnionMessageHop($this->issuerPubkey, str_repeat('bb', 16)),
                new OnionMessageHop($this->payerPubkey, str_repeat('cc', 24)),
            ],
        );

        $bytes = $path->toBytes();
        $decoded = BlindedPath::decodeMultiple($bytes);

        self::assertCount(1, $decoded);
        self::assertCount(3, $decoded[0]->hops);
        self::assertSame(str_repeat('aa', 8), $decoded[0]->hops[0]->encryptedData);
        self::assertSame(str_repeat('bb', 16), $decoded[0]->hops[1]->encryptedData);
        self::assertSame(str_repeat('cc', 24), $decoded[0]->hops[2]->encryptedData);
    }

    public function testMultiplePaths(): void
    {
        $paths = [
            new BlindedPath(
                $this->issuerPubkey,
                [new OnionMessageHop($this->payerPubkey, str_repeat('11', 8))],
            ),
            new BlindedPath(
                $this->payerPubkey,
                [new OnionMessageHop($this->issuerPubkey, str_repeat('22', 12))],
            ),
        ];

        $bytes = BlindedPath::encodeMultiple($paths);
        $decoded = BlindedPath::decodeMultiple($bytes);

        self::assertCount(2, $decoded);
        self::assertSame($this->issuerPubkey, $decoded[0]->blindingPubkey);
        self::assertSame($this->payerPubkey, $decoded[1]->blindingPubkey);
    }

    public function testBlindedPayInfoRoundTrip(): void
    {
        $payInfo = new BlindedPayInfo(
            feeBaseMsat: 5000,
            feeProportionalMillionths: 250,
            cltvExpiryDelta: 288,
            htlcMinimumMsat: gmp_init(2000),
            htlcMaximumMsat: gmp_init(5000000000),
            features: '0200',
        );

        $bytes = $payInfo->toBytes();
        $decoded = BlindedPayInfo::decodeMultiple($bytes);

        self::assertCount(1, $decoded);
        self::assertSame(5000, $decoded[0]->feeBaseMsat);
        self::assertSame(250, $decoded[0]->feeProportionalMillionths);
        self::assertSame(288, $decoded[0]->cltvExpiryDelta);
        self::assertSame(0, gmp_cmp(gmp_init(2000), $decoded[0]->htlcMinimumMsat));
        self::assertSame(0, gmp_cmp(gmp_init(5000000000), $decoded[0]->htlcMaximumMsat));
        self::assertSame('0200', $decoded[0]->features);
    }

    public function testBlindedPayInfoNoFeatures(): void
    {
        $payInfo = new BlindedPayInfo(
            feeBaseMsat: 1000,
            feeProportionalMillionths: 100,
            cltvExpiryDelta: 144,
            htlcMinimumMsat: gmp_init(1000),
            htlcMaximumMsat: gmp_init(1000000000),
        );

        $bytes = $payInfo->toBytes();
        $decoded = BlindedPayInfo::decodeMultiple($bytes);

        self::assertCount(1, $decoded);
        self::assertSame('', $decoded[0]->features);
    }

    public function testMultipleBlindedPayInfos(): void
    {
        $infos = [
            new BlindedPayInfo(1000, 100, 144, gmp_init(1000), gmp_init(1000000000)),
            new BlindedPayInfo(2000, 200, 288, gmp_init(2000), gmp_init(2000000000), 'ff'),
        ];

        $bytes = BlindedPayInfo::encodeMultiple($infos);
        $decoded = BlindedPayInfo::decodeMultiple($bytes);

        self::assertCount(2, $decoded);
        self::assertSame(1000, $decoded[0]->feeBaseMsat);
        self::assertSame(2000, $decoded[1]->feeBaseMsat);
        self::assertSame('ff', $decoded[1]->features);
    }

    public function testFallbackAddressRoundTrip(): void
    {
        $addr = new FallbackAddress(0, str_repeat('ab', 20));
        $bytes = $addr->toBytes();
        $decoded = FallbackAddress::decodeMultiple($bytes);

        self::assertCount(1, $decoded);
        self::assertSame(0, $decoded[0]->version);
        self::assertSame(str_repeat('ab', 20), $decoded[0]->address);
    }

    public function testMultipleFallbackAddresses(): void
    {
        $addresses = [
            new FallbackAddress(0, str_repeat('aa', 20)),
            new FallbackAddress(1, str_repeat('bb', 32)),
        ];

        $bytes = FallbackAddress::encodeMultiple($addresses);
        $decoded = FallbackAddress::decodeMultiple($bytes);

        self::assertCount(2, $decoded);
        self::assertSame(0, $decoded[0]->version);
        self::assertSame(str_repeat('aa', 20), $decoded[0]->address);
        self::assertSame(1, $decoded[1]->version);
        self::assertSame(str_repeat('bb', 32), $decoded[1]->address);
    }

    public function testEmptyEncryptedData(): void
    {
        $path = new BlindedPath(
            $this->issuerPubkey,
            [new OnionMessageHop($this->payerPubkey, '')],
        );

        $bytes = $path->toBytes();
        $decoded = BlindedPath::decodeMultiple($bytes);

        self::assertCount(1, $decoded);
        self::assertSame('', $decoded[0]->hops[0]->encryptedData);
    }
}
