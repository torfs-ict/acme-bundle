<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\RenewalInfo;

final class RenewalInfoTest extends TestCase
{
    public function testIsDueFromTheStartOfTheWindow(): void
    {
        $info = new RenewalInfo(new \DateTimeImmutable('2030-01-01 00:00 UTC'), new \DateTimeImmutable('2030-01-02 00:00 UTC'));

        self::assertFalse($info->isDue(new \DateTimeImmutable('2029-12-31 23:59 UTC')));
        self::assertTrue($info->isDue(new \DateTimeImmutable('2030-01-01 00:00 UTC')));
        self::assertTrue($info->isDue(new \DateTimeImmutable('2030-01-03 00:00 UTC')), 'past the window is still due');
    }
}
