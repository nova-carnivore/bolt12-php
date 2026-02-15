<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a single Type-Length-Value entry in a TLV stream.
 */
final readonly class TlvEntry
{
    /**
     * @param \GMP $type TLV type (BigSize)
     * @param list<int> $value Raw value bytes
     */
    public function __construct(
        public \GMP $type,
        public array $value,
    ) {
    }

    /**
     * Convenience factory from integer type.
     *
     * @param list<int> $value
     */
    public static function fromInt(int $type, array $value): self
    {
        return new self(gmp_init($type), $value);
    }

    /**
     * Get the length of the value in bytes.
     */
    public function length(): int
    {
        return count($this->value);
    }
}
