<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a single hop in a blinded path.
 */
final readonly class OnionMessageHop
{
    /**
     * @param string $nodeId 33-byte compressed public key (hex)
     * @param string $encryptedData Encrypted TLV payload (hex)
     */
    public function __construct(
        public string $nodeId,
        public string $encryptedData,
    ) {
    }
}
