<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Renewal\CertificateReport;
use TorfsIct\Acme\Renewal\Outcome;
use TorfsIct\Acme\Renewal\ReportFormatter;
use TorfsIct\Acme\Renewal\TargetStatus;
use TorfsIct\Acme\Tls\ProbeResult;

final class ReportFormatterTest extends TestCase
{
    private \DateTimeImmutable $now;

    protected function setUp(): void
    {
        $this->now = new \DateTimeImmutable('2026-06-01 12:00:00 UTC');
    }

    public function testSubjectNamesTheCertificatesThatNeedAttention(): void
    {
        $failed = new CertificateReport('idp', ['idp.example.test']);
        $failed->fail('boom');
        $expiring = new CertificateReport('www', ['www.example.test']);
        $expiring->targets[] = new TargetStatus('www', CertificateReportTest::probe(2), null, null);
        $renewed = self::report('api', Outcome::Renewed);

        self::assertSame('[certs.example.test] 2 certificate(s) need attention: idp, www', ReportFormatter::subject([$failed, $renewed, $expiring], $this->now, 14, '[certs.example.test]'));
        self::assertSame('2 certificate(s) need attention: idp, www', ReportFormatter::subject([$failed, $renewed, $expiring], $this->now, 14), 'no prefix by default');
    }

    public function testSubjectListsTheRenewedCertificatesOtherwise(): void
    {
        $reports = [self::report('idp', Outcome::Renewed), self::report('www', Outcome::Ok), self::report('api', Outcome::Renewed)];

        self::assertSame('[certs.example.test] renewed: idp, api', ReportFormatter::subject($reports, $this->now, 14, '[certs.example.test]'));
    }

    public function testTextDescribesEveryCertificateAndTarget(): void
    {
        $renewed = self::report('idp', Outcome::Renewed);
        $renewed->issuedSerial = 'C0FFEE';
        $renewed->reason = 'ARI window opened';
        $renewed->renewAt = new \DateTimeImmutable('2026-05-30 00:00:00 UTC');
        $renewed->explanationUrl = 'https://ca.example.test/incident';
        $renewed->notes[] = 'resumed the pending order';
        $renewed->targets[] = new TargetStatus('forge example/idp', CertificateReportTest::probe(90), 'installed certificate 12', null);
        $renewed->targets[] = new TargetStatus('cloudflare idp.example.test', CertificateReportTest::probe(90, trusted: false, error: 'self-signed'), null, null);

        $due = self::report('www', Outcome::Due);
        $due->reason = 'less than a third of the lifetime left';
        $due->targets[] = new TargetStatus('forge example/www', new ProbeResult('www.example.test', 'www.example.test', null, false, 'connection refused'), null, 'connection refused');
        $due->targets[] = new TargetStatus('forge example/www2', new ProbeResult('www.example.test', 'www.example.test', null, false, null), null, null);
        $due->targets[] = new TargetStatus('dry run', null, 'would install', null);

        $pending = self::report('api', Outcome::Pending);
        $reinstalled = self::report('cdn', Outcome::Reinstalled);

        self::assertSame(<<<'TEXT'
            Renewal run on host.example.test at 2026-06-01 12:00 UTC

            == idp (idp.example.test): RENEWED
              ! cloudflare idp.example.test: the served certificate does not verify: self-signed
              New certificate: serial C0FFEE
              Renewal: ARI window opened (due 2026-05-30)
              The CA's explanation: https://ca.example.test/incident
              - resumed the pending order
              * forge example/idp
                  serves idp.example.test, serial C0FFEE, issued by Test CA (Test Org), expires 2026-08-30 (90.0 days)
                  installed certificate 12
              * cloudflare idp.example.test
                  serves idp.example.test, serial C0FFEE, issued by Test CA (Test Org), expires 2026-08-30 (90.0 days) - NOT TRUSTED

            == www (www.example.test): DUE
              ! forge example/www: no certificate could be read (connection refused)
              ! forge example/www2: no certificate could be read (unknown error)
              Renewal: less than a third of the lifetime left
              * forge example/www
                  could not read the certificate: connection refused
              * forge example/www2
                  could not read the certificate: unknown error
              * dry run
                  would install

            == api (api.example.test): PENDING

            == cdn (cdn.example.test): REINSTALLED

            TEXT, ReportFormatter::text([$renewed, $due, $pending, $reinstalled], $this->now, 14, 'host.example.test'));
    }

    private static function report(string $name, Outcome $outcome): CertificateReport
    {
        $report = new CertificateReport($name, [$name.'.example.test']);
        $report->outcome = $outcome;

        return $report;
    }
}
