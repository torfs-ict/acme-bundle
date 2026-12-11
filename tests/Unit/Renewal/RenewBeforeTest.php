<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Renewal\RenewBefore;

final class RenewBeforeTest extends TestCase
{
    public function testParsesPercentagesAndDays(): void
    {
        self::assertSame(33 * 864, RenewBefore::parse('33%')->thresholdSeconds(100 * 86400) / 100);
        self::assertSame(30 * 86400, RenewBefore::parse(30)->thresholdSeconds(1));
        self::assertSame(16 * 86400, RenewBefore::parse('16d')->thresholdSeconds(1));
    }

    public function testRejectsNonsense(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Renew before must be a percentage of the lifetime ("33%") or a number of days ("30d").');
        RenewBefore::parse('150%');
    }
}
