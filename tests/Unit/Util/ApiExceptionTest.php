<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Util;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Util\ApiException;

final class ApiExceptionTest extends TestCase
{
    public function testKeepsTheStatusAndTheCause(): void
    {
        $cause = new \RuntimeException('connection reset');
        $e = new ApiException('Forge said no', 422, $cause);

        self::assertSame('Forge said no', $e->getMessage());
        self::assertSame(422, $e->status);
        self::assertSame($cause, $e->getPrevious());
        self::assertSame(0, new ApiException('timeout')->status, 'a transport failure has no HTTP status');
    }
}
