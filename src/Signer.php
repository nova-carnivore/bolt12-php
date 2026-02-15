<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

use GMP;
use Nova\Bitcoin\Bolt12\Exception\SignatureException;

/**
 * BIP-340 Schnorr signatures and BOLT 12 Merkle tree construction.
 *
 * Implements the signature calculation defined in the BOLT 12 spec
 * using tagged hashes and Merkle trees for multi-TLV signing.
 */
final class Signer
{
    // secp256k1 curve parameters
    private const string SECP256K1_P = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';
    private const string SECP256K1_N = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';
    private const string SECP256K1_GX = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    private const string SECP256K1_GY = '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';

    /**
     * Compute a tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg)
     *
     * @param list<int> $msg Message bytes
     * @return list<int> 32-byte hash
     */
    public static function taggedHash(string $tag, array $msg): array
    {
        $tagHash = hash('sha256', $tag, true);
        $input = $tagHash . $tagHash . Helpers::bytesToBinary($msg);

        return Helpers::binaryToBytes(hash('sha256', $input, true));
    }

    /**
     * Compute a tagged hash where the tag is already in byte form.
     *
     * @param list<int> $tagBytes Tag as raw bytes
     * @param list<int> $msg Message bytes
     * @return list<int> 32-byte hash
     */
    public static function taggedHashRaw(array $tagBytes, array $msg): array
    {
        $tagHash = hash('sha256', Helpers::bytesToBinary($tagBytes), true);
        $input = $tagHash . $tagHash . Helpers::bytesToBinary($msg);

        return Helpers::binaryToBytes(hash('sha256', $input, true));
    }

    /**
     * Compute the Merkle root of a set of TLV entries per BOLT 12 spec.
     *
     * The tree leaves are, in TLV-ascending order for each TLV:
     * 1. H("LnLeaf", tlv) — the full serialized TLV entry
     * 2. H("LnNonce"||first-tlv, tlv-type) — nonce leaf
     *
     * Inner nodes: H("LnBranch", lesser-SHA256||greater-SHA256)
     *
     * @param list<TlvEntry> $tlvs TLV entries (excluding signature TLVs 240-1000)
     * @return list<int> 32-byte Merkle root
     */
    public static function computeMerkleRoot(array $tlvs): array
    {
        $sorted = TlvStream::sortByType($tlvs);

        if ($sorted === []) {
            throw new SignatureException('Cannot compute Merkle root: no TLV entries');
        }

        // The first TLV (numerically lowest type) serialized in full
        $firstTlvBytes = TlvStream::serializeEntry($sorted[0]);

        // Build leaf pairs
        $leaves = [];
        foreach ($sorted as $entry) {
            $tlvBytes = TlvStream::serializeEntry($entry);
            $typeBytes = TlvStream::encodeBigSize($entry->type);

            // H("LnLeaf", tlv)
            $leaf = self::taggedHash('LnLeaf', $tlvBytes);

            // H("LnNonce"||first-tlv, tlv-type)
            $nonceTagBytes = Helpers::concatBytes(
                Helpers::stringToBytes('LnNonce'),
                $firstTlvBytes,
            );
            $nonce = self::taggedHashRaw($nonceTagBytes, $typeBytes);

            $leaves[] = $leaf;
            $leaves[] = $nonce;
        }

        return self::merkleReduce($leaves);
    }

    /**
     * Returns the signature tag for a BOLT 12 message type.
     * "lightning" + messagename + fieldname
     */
    public static function signatureTag(string $messageType, string $fieldName = 'signature'): string
    {
        return 'lightning' . $messageType . $fieldName;
    }

    /**
     * Sign a BOLT 12 message using BIP-340 Schnorr signatures.
     *
     * @param list<TlvEntry> $tlvs All non-signature TLV entries
     * @param string $privateKeyHex 32-byte private key (hex)
     * @param string $messageType Message name ("invoice_request" or "invoice")
     * @return string 64-byte BIP-340 Schnorr signature (hex)
     */
    public static function sign(array $tlvs, string $privateKeyHex, string $messageType): string
    {
        // Filter out signature TLVs (types 240-1000)
        $nonSigTlvs = array_values(array_filter(
            $tlvs,
            static fn (TlvEntry $t): bool => gmp_cmp($t->type, gmp_init(240)) < 0
                || gmp_cmp($t->type, gmp_init(1000)) > 0,
        ));

        $merkleRoot = self::computeMerkleRoot($nonSigTlvs);
        $tag = self::signatureTag($messageType);
        $msgHash = self::taggedHash($tag, $merkleRoot);

        return self::schnorrSign($msgHash, $privateKeyHex);
    }

    /**
     * Verify a BOLT 12 BIP-340 Schnorr signature.
     *
     * @param list<TlvEntry> $tlvs All TLV entries (including signature TLV 240)
     * @param string $signatureHex 64-byte Schnorr signature (hex)
     * @param string $publicKeyHex 33-byte compressed or 32-byte x-only public key (hex)
     * @param string $messageType Message name ("invoice_request" or "invoice")
     */
    public static function verify(array $tlvs, string $signatureHex, string $publicKeyHex, string $messageType): bool
    {
        if (strlen($signatureHex) !== 128) {
            throw new SignatureException(
                sprintf('Invalid signature length: expected 64 bytes, got %d', strlen($signatureHex) / 2),
            );
        }

        // Extract x-only public key
        $xOnlyHex = match (strlen($publicKeyHex)) {
            66 => substr($publicKeyHex, 2), // Strip 02/03 prefix
            64 => $publicKeyHex,
            default => throw new SignatureException(
                sprintf('Invalid public key length: expected 32 or 33 bytes, got %d', strlen($publicKeyHex) / 2),
            ),
        };

        // Filter out signature TLVs (types 240-1000)
        $nonSigTlvs = array_values(array_filter(
            $tlvs,
            static fn (TlvEntry $t): bool => gmp_cmp($t->type, gmp_init(240)) < 0
                || gmp_cmp($t->type, gmp_init(1000)) > 0,
        ));

        $merkleRoot = self::computeMerkleRoot($nonSigTlvs);
        $tag = self::signatureTag($messageType);
        $msgHash = self::taggedHash($tag, $merkleRoot);

        return self::schnorrVerify($msgHash, $signatureHex, $xOnlyHex);
    }

    /**
     * Sign an offer (optional per spec — offers generally aren't signed).
     *
     * @param string $offerString The encoded offer string
     * @param string $privateKeyHex 32-byte private key (hex)
     * @return string Signed offer string
     */
    public static function signOffer(string $offerString, string $privateKeyHex): string
    {
        $decoded = Bech32::decode($offerString);
        $tlvBytes = Bech32::convertBits($decoded['data'], 5, 8, false);
        $tlvs = TlvStream::decode($tlvBytes);

        $sig = self::sign($tlvs, $privateKeyHex, 'offer');
        $sigBytes = Helpers::hexToBytes($sig);
        $tlvs[] = TlvEntry::fromInt(240, $sigBytes);
        $tlvs = TlvStream::sortByType($tlvs);

        $encoded = TlvStream::encode($tlvs);
        $fiveBit = Bech32::convertBits($encoded, 8, 5, true);

        return Bech32::encode('lno', $fiveBit);
    }

    /**
     * Verify an offer's signature (if present).
     */
    public static function verifyOffer(string $offerString): bool
    {
        $decoded = Bech32::decode($offerString);
        $tlvBytes = Bech32::convertBits($decoded['data'], 5, 8, false);
        $tlvs = TlvStream::decode($tlvBytes);

        $signature = null;
        $issuerId = null;
        foreach ($tlvs as $entry) {
            if (gmp_cmp($entry->type, gmp_init(240)) === 0) {
                $signature = Helpers::bytesToHex($entry->value);
            }
            if (gmp_cmp($entry->type, gmp_init(22)) === 0) {
                $issuerId = Helpers::bytesToHex($entry->value);
            }
        }

        if ($signature === null || $issuerId === null) {
            return false;
        }

        return self::verify($tlvs, $signature, $issuerId, 'offer');
    }

    /**
     * Verify an invoice request's signature.
     */
    public static function verifyInvoiceRequest(InvoiceRequest $invReq): bool
    {
        return self::verify($invReq->tlvs, $invReq->signature, $invReq->payerId, 'invoice_request');
    }

    /**
     * Verify an invoice's signature.
     */
    public static function verifyInvoice(Invoice $invoice): bool
    {
        return self::verify($invoice->tlvs, $invoice->signature, $invoice->nodeId, 'invoice');
    }

    // ── BIP-340 Schnorr Implementation ────────────────────────────

    /**
     * BIP-340 Schnorr sign.
     *
     * @param list<int> $msgHash 32-byte message hash
     * @param string $privateKeyHex 32-byte private key (hex)
     * @return string 64-byte signature (hex)
     */
    private static function schnorrSign(array $msgHash, string $privateKeyHex): string
    {
        $p = gmp_init(self::SECP256K1_P, 16);
        $n = gmp_init(self::SECP256K1_N, 16);
        $gx = gmp_init(self::SECP256K1_GX, 16);
        $gy = gmp_init(self::SECP256K1_GY, 16);

        $d0 = gmp_init($privateKeyHex, 16);
        if (gmp_cmp($d0, 0) === 0 || gmp_cmp($d0, $n) >= 0) {
            throw new SignatureException('Private key must be in range [1, n-1]');
        }

        // P = d0 * G
        $pubPoint = self::pointMultiply($gx, $gy, $d0, $p, $n);
        if ($pubPoint === null) {
            throw new SignatureException('Public key is point at infinity');
        }

        // Negate d if Y(P) is odd
        $d = gmp_cmp(gmp_mod($pubPoint[1], gmp_init(2)), gmp_init(0)) !== 0
            ? gmp_sub($n, $d0)
            : $d0;

        $px = self::gmpToHex32($pubPoint[0]);

        // BIP-340 nonce: t = bytes(d) XOR tagged_hash("BIP0340/aux", a)
        // For deterministic signing, we use the message hash as aux
        $dBytes = Helpers::hexToBytes(self::gmpToHex32($d));
        $auxHash = self::taggedHash('BIP0340/aux', $msgHash);
        $t = [];
        for ($i = 0; $i < 32; $i++) {
            $t[] = $dBytes[$i] ^ $auxHash[$i];
        }

        // rand = tagged_hash("BIP0340/nonce", t || bytes(P) || m)
        $pxBytes = Helpers::hexToBytes($px);
        $randInput = Helpers::concatBytes($t, $pxBytes, $msgHash);
        $rand = self::taggedHash('BIP0340/nonce', $randInput);

        $k0 = gmp_mod(gmp_init(Helpers::bytesToHex($rand), 16), $n);
        if (gmp_cmp($k0, 0) === 0) {
            throw new SignatureException('Nonce is zero');
        }

        // R = k0 * G
        $R = self::pointMultiply($gx, $gy, $k0, $p, $n);
        if ($R === null) {
            throw new SignatureException('R is point at infinity');
        }

        // Negate k if Y(R) is odd
        $k = gmp_cmp(gmp_mod($R[1], gmp_init(2)), gmp_init(0)) !== 0
            ? gmp_sub($n, $k0)
            : $k0;

        $rx = self::gmpToHex32($R[0]);

        // e = tagged_hash("BIP0340/challenge", R.x || P.x || m) mod n
        $rxBytes = Helpers::hexToBytes($rx);
        $challengeInput = Helpers::concatBytes($rxBytes, $pxBytes, $msgHash);
        $eHash = self::taggedHash('BIP0340/challenge', $challengeInput);
        $e = gmp_mod(gmp_init(Helpers::bytesToHex($eHash), 16), $n);

        // s = (k + e * d) mod n
        $s = gmp_mod(gmp_add($k, gmp_mul($e, $d)), $n);

        return $rx . self::gmpToHex32($s);
    }

    /**
     * BIP-340 Schnorr verify.
     *
     * @param list<int> $msgHash 32-byte message hash
     * @param string $signatureHex 64-byte signature (hex)
     * @param string $publicKeyXOnlyHex 32-byte x-only public key (hex)
     */
    private static function schnorrVerify(array $msgHash, string $signatureHex, string $publicKeyXOnlyHex): bool
    {
        $p = gmp_init(self::SECP256K1_P, 16);
        $n = gmp_init(self::SECP256K1_N, 16);
        $gx = gmp_init(self::SECP256K1_GX, 16);
        $gy = gmp_init(self::SECP256K1_GY, 16);

        $px = gmp_init($publicKeyXOnlyHex, 16);
        if (gmp_cmp($px, $p) >= 0) {
            return false;
        }

        $r = gmp_init(substr($signatureHex, 0, 64), 16);
        $s = gmp_init(substr($signatureHex, 64, 64), 16);

        if (gmp_cmp($r, $p) >= 0 || gmp_cmp($s, $n) >= 0) {
            return false;
        }

        // Lift x: compute Y from X
        $y = self::liftX($px, $p);
        if ($y === null) {
            return false;
        }

        // e = tagged_hash("BIP0340/challenge", R.x || P.x || m) mod n
        $rxBytes = Helpers::hexToBytes(self::gmpToHex32($r));
        $pxBytes = Helpers::hexToBytes(self::gmpToHex32($px));
        $challengeInput = Helpers::concatBytes($rxBytes, $pxBytes, $msgHash);
        $eHash = self::taggedHash('BIP0340/challenge', $challengeInput);
        $e = gmp_mod(gmp_init(Helpers::bytesToHex($eHash), 16), $n);

        // R = s*G - e*P
        $sG = self::pointMultiply($gx, $gy, $s, $p, $n);
        $eP = self::pointMultiply($px, $y, $e, $p, $n);

        if ($sG === null) {
            return false;
        }
        if ($eP === null) {
            // If eP is infinity, R = sG
            $R = $sG;
        } else {
            // Negate eP
            $ePNeg = [$eP[0], gmp_mod(gmp_sub($p, $eP[1]), $p)];
            $R = self::pointAdd($sG[0], $sG[1], $ePNeg[0], $ePNeg[1], $p);
        }

        if ($R === null) {
            return false;
        }

        // Fail if Y(R) is odd
        if (gmp_cmp(gmp_mod($R[1], gmp_init(2)), gmp_init(0)) !== 0) {
            return false;
        }

        // Fail if X(R) != r
        return gmp_cmp($R[0], $r) === 0;
    }

    /**
     * Lift x-coordinate to a point on secp256k1.
     * Returns even Y, or null if not on curve.
     */
    private static function liftX(GMP $x, GMP $p): ?GMP
    {
        // y² = x³ + 7 mod p
        $ySq = gmp_mod(gmp_add(gmp_powm($x, gmp_init(3), $p), gmp_init(7)), $p);

        // y = y² ^ ((p+1)/4) mod p
        $exp = gmp_div_q(gmp_add($p, gmp_init(1)), gmp_init(4));
        $y = gmp_powm($ySq, $exp, $p);

        // Check y² = ySq mod p
        if (gmp_cmp(gmp_powm($y, gmp_init(2), $p), $ySq) !== 0) {
            return null;
        }

        // Return even y
        if (gmp_cmp(gmp_mod($y, gmp_init(2)), gmp_init(0)) !== 0) {
            $y = gmp_sub($p, $y);
        }

        return $y;
    }

    // ── Elliptic Curve Arithmetic ─────────────────────────────────

    /**
     * Point addition on secp256k1.
     *
     * @return array{0: GMP, 1: GMP}|null
     */
    private static function pointAdd(GMP $x1, GMP $y1, GMP $x2, GMP $y2, GMP $p): ?array
    {
        if (gmp_cmp($x1, $x2) === 0 && gmp_cmp($y1, $y2) === 0) {
            return self::pointDouble($x1, $y1, $p);
        }

        if (gmp_cmp($x1, $x2) === 0) {
            return null; // Point at infinity
        }

        $dx = gmp_mod(gmp_sub($x2, $x1), $p);
        if (gmp_cmp($dx, 0) < 0) {
            $dx = gmp_add($dx, $p);
        }
        $dy = gmp_mod(gmp_sub($y2, $y1), $p);
        if (gmp_cmp($dy, 0) < 0) {
            $dy = gmp_add($dy, $p);
        }

        $inv = gmp_invert($dx, $p);
        if ($inv === false) {
            return null;
        }

        $s = gmp_mod(gmp_mul($dy, $inv), $p);
        $x3 = gmp_mod(gmp_sub(gmp_sub(gmp_mul($s, $s), $x1), $x2), $p);
        if (gmp_cmp($x3, 0) < 0) {
            $x3 = gmp_add($x3, $p);
        }
        $y3 = gmp_mod(gmp_sub(gmp_mul($s, gmp_sub($x1, $x3)), $y1), $p);
        if (gmp_cmp($y3, 0) < 0) {
            $y3 = gmp_add($y3, $p);
        }

        return [$x3, $y3];
    }

    /**
     * Point doubling on secp256k1.
     *
     * @return array{0: GMP, 1: GMP}|null
     */
    private static function pointDouble(GMP $x, GMP $y, GMP $p): ?array
    {
        if (gmp_cmp($y, 0) === 0) {
            return null;
        }

        // s = (3 * x² + a) / (2 * y) mod p (a = 0 for secp256k1)
        $numerator = gmp_mod(gmp_mul(gmp_init(3), gmp_mul($x, $x)), $p);
        $denominator = gmp_mod(gmp_mul(gmp_init(2), $y), $p);

        $inv = gmp_invert($denominator, $p);
        if ($inv === false) {
            return null;
        }

        $s = gmp_mod(gmp_mul($numerator, $inv), $p);
        $x3 = gmp_mod(gmp_sub(gmp_mul($s, $s), gmp_mul(gmp_init(2), $x)), $p);
        if (gmp_cmp($x3, 0) < 0) {
            $x3 = gmp_add($x3, $p);
        }
        $y3 = gmp_mod(gmp_sub(gmp_mul($s, gmp_sub($x, $x3)), $y), $p);
        if (gmp_cmp($y3, 0) < 0) {
            $y3 = gmp_add($y3, $p);
        }

        return [$x3, $y3];
    }

    /**
     * Scalar multiplication using double-and-add.
     *
     * @return array{0: GMP, 1: GMP}|null
     */
    private static function pointMultiply(GMP $gx, GMP $gy, GMP $scalar, GMP $p, GMP $n): ?array
    {
        $k = gmp_mod($scalar, $n);
        if (gmp_cmp($k, 0) === 0) {
            return null;
        }

        $result = null;
        $currentX = $gx;
        $currentY = $gy;

        $bits = gmp_strval($k, 2);
        for ($i = strlen($bits) - 1; $i >= 0; $i--) {
            if ($bits[$i] === '1') {
                if ($result === null) {
                    $result = [$currentX, $currentY];
                } else {
                    $result = self::pointAdd($result[0], $result[1], $currentX, $currentY, $p);
                }
            }
            if ($i > 0) {
                $current = self::pointDouble($currentX, $currentY, $p);
                if ($current === null) {
                    break;
                }
                $currentX = $current[0];
                $currentY = $current[1];
            }
        }

        return $result;
    }

    /**
     * Get the compressed public key (hex) for a private key.
     *
     * @return string 33-byte compressed public key (hex)
     */
    public static function getPublicKey(string $privateKeyHex): string
    {
        $p = gmp_init(self::SECP256K1_P, 16);
        $n = gmp_init(self::SECP256K1_N, 16);
        $gx = gmp_init(self::SECP256K1_GX, 16);
        $gy = gmp_init(self::SECP256K1_GY, 16);

        $d = gmp_init($privateKeyHex, 16);
        $point = self::pointMultiply($gx, $gy, $d, $p, $n);

        if ($point === null) {
            throw new SignatureException('Invalid private key');
        }

        $prefix = gmp_cmp(gmp_mod($point[1], gmp_init(2)), gmp_init(0)) === 0 ? '02' : '03';

        return $prefix . self::gmpToHex32($point[0]);
    }

    /**
     * Convert GMP to zero-padded 32-byte hex string.
     */
    private static function gmpToHex32(GMP $n): string
    {
        return str_pad(gmp_strval($n, 16), 64, '0', STR_PAD_LEFT);
    }

    // ── Merkle helpers ────────────────────────────────────────────

    /**
     * H("LnBranch", lesser || greater) — ordering is lexicographic.
     *
     * @param list<int> $a
     * @param list<int> $b
     * @return list<int>
     */
    private static function branchHash(array $a, array $b): array
    {
        $cmp = self::compareBytes($a, $b);
        $lesser = $cmp <= 0 ? $a : $b;
        $greater = $cmp <= 0 ? $b : $a;

        return self::taggedHash('LnBranch', Helpers::concatBytes($lesser, $greater));
    }

    /**
     * Lexicographic comparison of two byte arrays.
     *
     * @param list<int> $a
     * @param list<int> $b
     */
    private static function compareBytes(array $a, array $b): int
    {
        $len = min(count($a), count($b));
        for ($i = 0; $i < $len; $i++) {
            if ($a[$i] < $b[$i]) {
                return -1;
            }
            if ($a[$i] > $b[$i]) {
                return 1;
            }
        }

        return count($a) - count($b);
    }

    /**
     * Reduce an array of hashes into a single Merkle root.
     *
     * @param list<list<int>> $hashes
     * @return list<int>
     */
    private static function merkleReduce(array $hashes): array
    {
        if (count($hashes) === 0) {
            throw new SignatureException('Cannot reduce empty hash array');
        }
        if (count($hashes) === 1) {
            return $hashes[0];
        }

        $next = [];
        $i = 0;
        while ($i < count($hashes)) {
            if ($i + 1 < count($hashes)) {
                $next[] = self::branchHash($hashes[$i], $hashes[$i + 1]);
                $i += 2;
            } else {
                $next[] = $hashes[$i];
                $i++;
            }
        }

        return self::merkleReduce($next);
    }
}
