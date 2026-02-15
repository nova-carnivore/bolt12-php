<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12;

/**
 * Represents a decoded BOLT 12 Invoice Error.
 *
 * Sent in response to an invoice_request or invoice to indicate an error.
 * Invoice errors are NOT bech32-encoded (raw TLV via onion messages).
 */
final readonly class InvoiceError
{
    /**
     * @param string $error Human-readable error message (required)
     * @param list<TlvEntry> $tlvs Raw TLV entries
     * @param \GMP|null $erroneousField TLV type that caused the error
     * @param string|null $suggestedValue Suggested replacement value (hex)
     */
    public function __construct(
        public string $error,
        public array $tlvs,
        public ?\GMP $erroneousField = null,
        public ?string $suggestedValue = null,
    ) {
    }
}
