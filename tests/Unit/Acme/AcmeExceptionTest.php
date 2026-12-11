<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\AcmeException;

final class AcmeExceptionTest extends TestCase
{
    public function testDescribesAProblemDocument(): void
    {
        $e = AcmeException::fromProblem(['type' => 'urn:ietf:params:acme:error:rateLimited', 'detail' => 'too many orders'], 429, 'ACME newOrder');

        self::assertSame('ACME newOrder: too many orders (urn:ietf:params:acme:error:rateLimited, HTTP 429)', $e->getMessage());
        self::assertSame('urn:ietf:params:acme:error:rateLimited', $e->type);
        self::assertSame(429, $e->status);
        self::assertTrue($e->isType('rateLimited'));
        self::assertFalse($e->isType('badNonce'));
    }

    public function testDescribesAProblemWithoutTypeOrDetail(): void
    {
        $e = AcmeException::fromProblem(['type' => 42], 500, 'ACME order');

        self::assertSame('ACME order: no detail given (unknown problem, HTTP 500)', $e->getMessage());
        self::assertNull($e->type);
        self::assertFalse($e->isType('serverInternal'));
    }
}
