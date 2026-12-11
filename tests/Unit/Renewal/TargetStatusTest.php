<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Renewal\TargetStatus;
use TorfsIct\Acme\Tls\ProbeResult;

final class TargetStatusTest extends TestCase
{
    public function testCountsTheDaysLeftOnTheServedCertificate(): void
    {
        $now = new \DateTimeImmutable('2026-06-01 12:00:00 UTC');

        self::assertSame(10.0, new TargetStatus('served', CertificateReportTest::probe(10), null, null)->daysLeft($now));
        self::assertNull(new TargetStatus('unreadable', new ProbeResult('a.test', 'a.test', null, false, 'refused'), null, 'refused')->daysLeft($now));
        self::assertNull(new TargetStatus('not probed', null, null, null)->daysLeft($now));
    }
}
