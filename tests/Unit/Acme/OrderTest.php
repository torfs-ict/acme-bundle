<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\Order;

final class OrderTest extends TestCase
{
    public function testKeepsTheErrorDetailOrTheWholeError(): void
    {
        self::assertSame('CAA forbids it', self::order('invalid', ['detail' => 'CAA forbids it'])->error);
        self::assertSame('{"type":"urn:ietf:params:acme:error:caa"}', self::order('invalid', ['type' => 'urn:ietf:params:acme:error:caa'])->error);
        self::assertNull(self::order('valid')->error);
    }

    /**
     * @param array<string, string>|null $error
     */
    private static function order(string $status, ?array $error = null): Order
    {
        return Order::fromArray('https://acme.test/order/1', [
            'status' => $status,
            'identifiers' => [['type' => 'dns', 'value' => 'example.test']],
            'authorizations' => ['https://acme.test/authz/1'],
            'finalize' => 'https://acme.test/finalize/1',
            'error' => $error,
        ]);
    }
}
