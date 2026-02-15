<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a BIP-353 name (user@domain).
 */
final readonly class Bip353Name
{
    public function __construct(
        public string $name,
        public string $domain,
    ) {
    }

    /**
     * Encode to TLV value bytes.
     * Format: u8 name_len, name, u8 domain_len, domain.
     *
     * @return list<int>
     */
    public function toBytes(): array
    {
        $nameBytes = Helpers::stringToBytes($this->name);
        $domainBytes = Helpers::stringToBytes($this->domain);

        if (count($nameBytes) > 255) {
            throw new Exception\EncodeException('BIP-353 name too long (max 255 bytes)');
        }
        if (count($domainBytes) > 255) {
            throw new Exception\EncodeException('BIP-353 domain too long (max 255 bytes)');
        }

        return Helpers::concatBytes(
            [count($nameBytes)],
            $nameBytes,
            [count($domainBytes)],
            $domainBytes,
        );
    }

    /**
     * Decode from TLV value bytes.
     *
     * @param list<int> $bytes
     */
    public static function fromBytes(array $bytes): self
    {
        $offset = 0;
        $len = count($bytes);

        if ($offset >= $len) {
            throw new Exception\DecodeException('Malformed invreq_bip_353_name: missing name_len');
        }
        $nameLen = $bytes[$offset];
        $offset++;

        if ($offset + $nameLen > $len) {
            throw new Exception\DecodeException('Malformed invreq_bip_353_name: truncated name');
        }
        $name = Helpers::bytesToString(array_slice($bytes, $offset, $nameLen));
        $offset += $nameLen;

        if ($offset >= $len) {
            throw new Exception\DecodeException('Malformed invreq_bip_353_name: missing domain_len');
        }
        $domainLen = $bytes[$offset];
        $offset++;

        if ($offset + $domainLen > $len) {
            throw new Exception\DecodeException('Malformed invreq_bip_353_name: truncated domain');
        }
        $domain = Helpers::bytesToString(array_slice($bytes, $offset, $domainLen));

        // Validate characters per spec: 0-9, a-z, A-Z, -, _, .
        if (preg_match('/^[0-9a-zA-Z\-_.]+$/', $name) !== 1) {
            throw new Exception\DecodeException(
                sprintf('Invalid BIP-353 name: contains invalid characters: "%s"', $name),
            );
        }
        if (preg_match('/^[0-9a-zA-Z\-_.]+$/', $domain) !== 1) {
            throw new Exception\DecodeException(
                sprintf('Invalid BIP-353 domain: contains invalid characters: "%s"', $domain),
            );
        }

        return new self($name, $domain);
    }
}
