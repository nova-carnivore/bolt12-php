<?php

declare(strict_types=1);

namespace Nova\Bitcoin\Bolt12\Tests;

use Nova\Bitcoin\Bolt12\Decoder;
use Nova\Bitcoin\Bolt12\Encoder;
use Nova\Bitcoin\Bolt12\Exception\DecodeException;
use Nova\Bitcoin\Bolt12\Exception\EncodeException;
use Nova\Bitcoin\Bolt12\Helpers;
use PHPUnit\Framework\TestCase;

/**
 * Tests for BOLT 12 Invoice Error encoding/decoding.
 */
final class InvoiceErrorTest extends TestCase
{
    public function testEncodeDecodeMinimalError(): void
    {
        $bytes = Encoder::encodeInvoiceError(error: 'Unknown offer');

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame('Unknown offer', $decoded->error);
        self::assertNull($decoded->erroneousField);
        self::assertNull($decoded->suggestedValue);
    }

    public function testEncodeDecodeWithErroneousField(): void
    {
        $bytes = Encoder::encodeInvoiceError(
            error: 'Invalid amount',
            erroneousField: gmp_init(82),
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame('Invalid amount', $decoded->error);
        self::assertSame(0, gmp_cmp(gmp_init(82), $decoded->erroneousField));
        self::assertNull($decoded->suggestedValue);
    }

    public function testEncodeDecodeWithAllFields(): void
    {
        $suggestedAmount = Helpers::bytesToHex(Helpers::encodeTu64(gmp_init(100000)));

        $bytes = Encoder::encodeInvoiceError(
            error: 'Amount too low',
            erroneousField: gmp_init(82),
            suggestedValue: $suggestedAmount,
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame('Amount too low', $decoded->error);
        self::assertSame(0, gmp_cmp(gmp_init(82), $decoded->erroneousField));
        self::assertNotNull($decoded->suggestedValue);
        self::assertSame($suggestedAmount, $decoded->suggestedValue);
    }

    public function testLargeErroneousField(): void
    {
        $bytes = Encoder::encodeInvoiceError(
            error: 'Unknown field',
            erroneousField: gmp_init(1000000000),
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame(0, gmp_cmp(gmp_init(1000000000), $decoded->erroneousField));
    }

    public function testZeroErroneousField(): void
    {
        $bytes = Encoder::encodeInvoiceError(
            error: 'Bad metadata',
            erroneousField: gmp_init(0),
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame(0, gmp_cmp(gmp_init(0), $decoded->erroneousField));
    }

    public function testLongErrorMessage(): void
    {
        $longMessage = str_repeat('A', 1000);
        $bytes = Encoder::encodeInvoiceError(error: $longMessage);

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame($longMessage, $decoded->error);
    }

    public function testUnicodeErrorMessage(): void
    {
        $unicodeMsg = 'Error: amount ≤ minimum (₿0.001)';
        $bytes = Encoder::encodeInvoiceError(error: $unicodeMsg);

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame($unicodeMsg, $decoded->error);
    }

    public function testLargeSuggestedValue(): void
    {
        $largeValue = '';
        for ($i = 0; $i < 256; $i++) {
            $largeValue .= str_pad(dechex($i & 0xFF), 2, '0', STR_PAD_LEFT);
        }

        $bytes = Encoder::encodeInvoiceError(
            error: 'Try this instead',
            erroneousField: gmp_init(16),
            suggestedValue: $largeValue,
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertSame($largeValue, $decoded->suggestedValue);
    }

    public function testPreservesTlvEntries(): void
    {
        $bytes = Encoder::encodeInvoiceError(
            error: 'Test',
            erroneousField: gmp_init(10),
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        self::assertNotEmpty($decoded->tlvs);
        self::assertGreaterThanOrEqual(2, count($decoded->tlvs));
    }

    public function testTlvsInAscendingOrder(): void
    {
        $bytes = Encoder::encodeInvoiceError(
            error: 'Ordered test',
            erroneousField: gmp_init(82),
            suggestedValue: '01',
        );

        $decoded = Decoder::decodeInvoiceError($bytes);
        for ($i = 1; $i < count($decoded->tlvs); $i++) {
            self::assertGreaterThan(
                gmp_intval($decoded->tlvs[$i - 1]->type),
                gmp_intval($decoded->tlvs[$i]->type),
                'TLV types should be ascending',
            );
        }
    }

    public function testRejectEmptyErrorMessage(): void
    {
        $this->expectException(EncodeException::class);
        $this->expectExceptionMessage('Invoice error must have an error message');

        Encoder::encodeInvoiceError(error: '');
    }

    public function testRejectSuggestedValueWithoutErroneousField(): void
    {
        $this->expectException(EncodeException::class);
        $this->expectExceptionMessage('Invoice error with suggested_value must also set erroneous_field');

        Encoder::encodeInvoiceError(
            error: 'Bad field',
            suggestedValue: '01',
        );
    }

    public function testRejectDecodingMissingErrorMessage(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Invoice error must have an error message');

        // Manually create TLV with only erroneous_field, no error
        Decoder::decodeInvoiceError([1, 1, 82]); // type=1, length=1, value=82
    }

    public function testRejectDecodingSuggestedValueWithoutField(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Invoice error has suggested_value without erroneous_field');

        // type=3, len=1, val=01, type=5, len=4, val="test"
        Decoder::decodeInvoiceError([3, 1, 0x01, 5, 4, 0x74, 0x65, 0x73, 0x74]);
    }

    public function testRejectDecodingEmptyBytes(): void
    {
        $this->expectException(DecodeException::class);
        $this->expectExceptionMessage('Invoice error must have an error message');

        Decoder::decodeInvoiceError([]);
    }

    public function testRoundTripForCommonFields(): void
    {
        $fields = [
            ['type' => 2, 'name' => 'offer_chains'],
            ['type' => 8, 'name' => 'offer_amount'],
            ['type' => 10, 'name' => 'offer_description'],
            ['type' => 80, 'name' => 'invreq_chain'],
            ['type' => 82, 'name' => 'invreq_amount'],
            ['type' => 86, 'name' => 'invreq_quantity'],
            ['type' => 88, 'name' => 'invreq_payer_id'],
            ['type' => 160, 'name' => 'invoice_paths'],
            ['type' => 168, 'name' => 'invoice_payment_hash'],
            ['type' => 170, 'name' => 'invoice_amount'],
        ];

        foreach ($fields as $field) {
            $bytes = Encoder::encodeInvoiceError(
                error: sprintf('Problem with %s', $field['name']),
                erroneousField: gmp_init($field['type']),
            );

            $decoded = Decoder::decodeInvoiceError($bytes);
            self::assertSame(sprintf('Problem with %s', $field['name']), $decoded->error);
            self::assertSame(0, gmp_cmp(gmp_init($field['type']), $decoded->erroneousField));
        }
    }
}
