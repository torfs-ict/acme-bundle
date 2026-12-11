<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Renewal\CertificateReport;
use TorfsIct\Acme\Renewal\Outcome;
use TorfsIct\Acme\Renewal\TargetStatus;
use TorfsIct\Acme\Tls\Certificate;
use TorfsIct\Acme\Tls\ProbeResult;

final class CertificateReportTest extends TestCase
{
    private \DateTimeImmutable $now;

    protected function setUp(): void
    {
        $this->now = new \DateTimeImmutable('2026-06-01 12:00:00 UTC');
    }

    public function testNeedsNoAttentionWhenEverythingIsServedAndFresh(): void
    {
        $report = new CertificateReport('idp', ['idp.example.test']);
        $report->targets[] = new TargetStatus('forge idp.example.test', self::probe(60), null, null);
        $report->targets[] = new TargetStatus('not probed', null, null, null);
        $report->pendingSince = $this->now->modify('-1 day');

        self::assertSame(Outcome::Ok, $report->outcome);
        self::assertFalse($report->needsAttention($this->now, 14));
        self::assertSame([], $report->problems($this->now, 14));
    }

    public function testFailingRecordsTheError(): void
    {
        $report = new CertificateReport('idp', ['idp.example.test']);
        $report->fail('order failed');
        $report->fail('order failed');

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['order failed', 'order failed'], $report->errors);
        self::assertSame(['order failed'], $report->problems($this->now, 14), 'problems are listed once');
        self::assertTrue($report->needsAttention($this->now, 14));
    }

    public function testListsWhatIsWrongWithTheServedCertificates(): void
    {
        $report = new CertificateReport('idp', ['idp.example.test']);
        $report->targets = [
            new TargetStatus('down', new ProbeResult('a.test', 'a.test', null, false, 'a.test:443: connection refused'), null, null),
            new TargetStatus('silent', new ProbeResult('b.test', 'b.test', null, false, null), null, null),
            new TargetStatus('untrusted', self::probe(60, trusted: false, error: 'self-signed'), null, null),
            new TargetStatus('untrusted without a reason', self::probe(60, trusted: false), null, null),
            new TargetStatus('expiring', self::probe(3.5), null, null),
            new TargetStatus('expired', self::probe(-2), null, null),
        ];
        $report->pendingSince = new \DateTimeImmutable('2026-05-20 08:30:00 UTC');

        self::assertSame([
            'down: no certificate could be read (a.test:443: connection refused)',
            'silent: no certificate could be read (unknown error)',
            'untrusted: the served certificate does not verify: self-signed',
            'untrusted without a reason: the served certificate does not verify: unknown error',
            'expiring: the served certificate expires in 3.5 days (2026-06-05 00:00 UTC)',
            'expired: the served certificate EXPIRED on 2026-05-30',
            'the certificate order has been pending since 2026-05-20 08:30 - check with the CA (for OV/EV, the organisation validation)',
        ], $report->problems($this->now, 14));
    }

    public function testScalesTheAlertThresholdDownForShortLivedCertificates(): void
    {
        $report = new CertificateReport('dev', ['dev.example.test']);
        $report->targets = [
            new TargetStatus('6-day, renewing', self::probe(3, lifetimeDays: 6), null, null),
            new TargetStatus('6-day, overdue', self::probe(0.5, lifetimeDays: 6), null, null),
            new TargetStatus('45-day', self::probe(7, lifetimeDays: 45), null, null),
            new TargetStatus('1-year', self::probe(10, lifetimeDays: 365), null, null),
        ];

        self::assertSame([
            '6-day, overdue: the served certificate expires in 0.5 days (2026-06-02 00:00 UTC)',
            '45-day: the served certificate expires in 7.0 days (2026-06-08 12:00 UTC)',
            '1-year: the served certificate expires in 10.0 days (2026-06-11 12:00 UTC)',
        ], $report->problems($this->now, 14));
    }

    public static function probe(float $daysLeft, bool $trusted = true, ?string $error = null, int $lifetimeDays = 90): ProbeResult
    {
        $now = new \DateTimeImmutable('2026-06-01 12:00:00 UTC');
        $notAfter = $now->modify(\sprintf('%+d seconds', (int) round($daysLeft * 86400)));
        $certificate = new Certificate('', 'C0FFEE', $notAfter->modify(\sprintf('-%d days', $lifetimeDays)), $notAfter, 'idp.example.test', 'Test CA (Test Org)', ['idp.example.test'], null);

        return new ProbeResult('idp.example.test', '192.0.2.1', $certificate, $trusted, $error);
    }
}
