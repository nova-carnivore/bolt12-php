<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\Decoder;
use Nova\Bitcoin\Bolt12\Encoder;
use Nova\Bitcoin\Bolt12\Exception\SignatureException;
use Nova\Bitcoin\Bolt12\Helpers;
use Nova\Bitcoin\Bolt12\InvoiceRequest;
use Nova\Bitcoin\Bolt12\Signer;
use Nova\Bitcoin\Bolt12\TlvEntry;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BIP-340 Schnorr signatures and Merkle tree.
 */
final class SignatureTest extends TestCase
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

    public function testGetPublicKey(): void
    {
        $pubkey = Signer::getPublicKey(self::ISSUER_PRIVKEY);
        self::assertSame(66, strlen($pubkey)); // 33 bytes = 66 hex chars
        self::assertMatchesRegularExpression('/^0[23][0-9a-f]{64}$/', $pubkey);
    }

    public function testVerifyInvoiceRequestSignature(): void
    {
        $metadata = str_repeat('ab', 32);

        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'Verify test',
            offerIssuerId: $this->issuerPubkey,
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);

        $valid = Signer::verify(
            $decoded->tlvs,
            $decoded->signature,
            $decoded->payerId,
            'invoice_request',
        );
        self::assertTrue($valid);
    }

    public function testRejectSignatureWithWrongKey(): void
    {
        $metadata = str_repeat('ab', 32);

        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'Wrong key test',
            offerIssuerId: $this->issuerPubkey,
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);

        // Use the issuer's pubkey instead of payer's — should fail
        $valid = Signer::verify(
            $decoded->tlvs,
            $decoded->signature,
            $this->issuerPubkey,
            'invoice_request',
        );
        self::assertFalse($valid);
    }

    public function testRejectCorruptedSignature(): void
    {
        $metadata = str_repeat('ab', 32);

        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'Corrupt sig test',
            offerIssuerId: $this->issuerPubkey,
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);

        // Corrupt first byte
        $corruptedSig = 'ff' . substr($decoded->signature, 2);

        $valid = Signer::verify(
            $decoded->tlvs,
            $corruptedSig,
            $decoded->payerId,
            'invoice_request',
        );
        self::assertFalse($valid);
    }

    public function testRejectInvalidSignatureLength(): void
    {
        $this->expectException(SignatureException::class);
        $this->expectExceptionMessage('Invalid signature length');

        Signer::verify(
            [],
            str_repeat('00', 63), // 63 bytes, not 64
            $this->issuerPubkey,
            'invoice',
        );
    }

    public function testRejectInvalidPublicKeyLength(): void
    {
        $this->expectException(SignatureException::class);
        $this->expectExceptionMessage('Invalid public key length');

        Signer::verify(
            [],
            str_repeat('00', 64),
            str_repeat('00', 31), // 31 bytes, not 32/33
            'invoice',
        );
    }

    public function testVerifyWith32ByteXOnlyPublicKey(): void
    {
        $metadata = str_repeat('ab', 32);

        $encoded = Encoder::encodeInvoiceRequest(
            invreqMetadata: $metadata,
            payerId: $this->payerPubkey,
            payerPrivateKey: self::PAYER_PRIVKEY,
            offerDescription: 'X-only test',
            offerIssuerId: $this->issuerPubkey,
        );

        $decoded = Decoder::decode($encoded);
        self::assertInstanceOf(InvoiceRequest::class, $decoded);

        // Use x-only (32-byte) version of the public key
        $xOnlyPubkey = substr($decoded->payerId, 2);
        $valid = Signer::verify(
            $decoded->tlvs,
            $decoded->signature,
            $xOnlyPubkey,
            'invoice_request',
        );
        self::assertTrue($valid);
    }

    public function testTaggedHashProduces32Bytes(): void
    {
        $hash = Signer::taggedHash('test', Helpers::stringToBytes('hello'));
        self::assertCount(32, $hash);
    }

    public function testTaggedHashIsDeterministic(): void
    {
        $h1 = Signer::taggedHash('tag', Helpers::stringToBytes('msg'));
        $h2 = Signer::taggedHash('tag', Helpers::stringToBytes('msg'));
        self::assertSame($h1, $h2);
    }

    public function testTaggedHashDiffersForDifferentTags(): void
    {
        $h1 = Signer::taggedHash('tag1', Helpers::stringToBytes('msg'));
        $h2 = Signer::taggedHash('tag2', Helpers::stringToBytes('msg'));
        self::assertNotSame($h1, $h2);
    }

    public function testTaggedHashDiffersForDifferentMessages(): void
    {
        $h1 = Signer::taggedHash('tag', Helpers::stringToBytes('msg1'));
        $h2 = Signer::taggedHash('tag', Helpers::stringToBytes('msg2'));
        self::assertNotSame($h1, $h2);
    }

    public function testMerkleRootSingleTlv(): void
    {
        $tlvs = [TlvEntry::fromInt(10, Helpers::stringToBytes('hello'))];
        $root = Signer::computeMerkleRoot($tlvs);
        self::assertCount(32, $root);
    }

    public function testMerkleRootMultipleTlvs(): void
    {
        $tlvs = [
            TlvEntry::fromInt(0, [0x01, 0x02, 0x03, 0x04]),
            TlvEntry::fromInt(10, Helpers::stringToBytes('hello')),
            TlvEntry::fromInt(22, array_fill(0, 33, 0xFF)),
        ];
        $root = Signer::computeMerkleRoot($tlvs);
        self::assertCount(32, $root);
    }

    public function testMerkleRootIsConsistent(): void
    {
        $tlvs = [TlvEntry::fromInt(10, Helpers::stringToBytes('test'))];
        $root1 = Signer::computeMerkleRoot($tlvs);
        $root2 = Signer::computeMerkleRoot($tlvs);
        self::assertSame($root1, $root2);
    }

    public function testMerkleRootDiffersForDifferentTlvs(): void
    {
        $tlvs1 = [TlvEntry::fromInt(10, Helpers::stringToBytes('aaaa'))];
        $tlvs2 = [TlvEntry::fromInt(10, Helpers::stringToBytes('bbbb'))];
        $root1 = Signer::computeMerkleRoot($tlvs1);
        $root2 = Signer::computeMerkleRoot($tlvs2);
        self::assertNotSame($root1, $root2);
    }

    public function testMerkleRootEmptyTlvsThrows(): void
    {
        $this->expectException(SignatureException::class);
        $this->expectExceptionMessage('Cannot compute Merkle root');

        Signer::computeMerkleRoot([]);
    }

    public function testSignatureTag(): void
    {
        self::assertSame('lightninginvoice_requestsignature', Signer::signatureTag('invoice_request'));
        self::assertSame('lightninginvoicesignature', Signer::signatureTag('invoice'));
        self::assertSame('lightningoffersignature', Signer::signatureTag('offer'));
    }
}
