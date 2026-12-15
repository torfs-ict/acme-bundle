<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

/**
 * The plain-text summary that goes out by email.
 */
final class ReportFormatter
{
    /**
     * A mail subject for a run's reports, e.g. "[certs.example.com] renewed: www".
     *
     * @param list<CertificateReport> $reports
     * @param string                  $prefix  put in front, e.g. the application's host name in brackets
     */
    public static function subject(array $reports, \DateTimeImmutable $now, int $criticalDays, string $prefix = ''): string
    {
        $prefix = '' === $prefix ? '' : $prefix.' ';
        $attention = array_filter($reports, static fn (CertificateReport $r): bool => $r->needsAttention($now, $criticalDays));
        if ([] !== $attention) {
            return $prefix.\sprintf('%d certificate(s) need attention: %s', \count($attention), implode(', ', array_map(static fn (CertificateReport $r): string => $r->name, $attention)));
        }

        $renewed = array_filter($reports, static fn (CertificateReport $r): bool => Outcome::Renewed === $r->outcome);

        return $prefix.\sprintf('renewed: %s', implode(', ', array_map(static fn (CertificateReport $r): string => $r->name, $renewed)));
    }

    /**
     * @param list<CertificateReport> $reports
     */
    public static function text(array $reports, \DateTimeImmutable $now, int $criticalDays, string $host): string
    {
        $lines = [\sprintf('Renewal run on %s at %s', $host, $now->format('Y-m-d H:i T')), ''];

        foreach ($reports as $report) {
            $lines[] = \sprintf('== %s (%s): %s', $report->name, implode(', ', $report->domains), strtoupper($report->outcome->value));
            foreach ($report->problems($now, $criticalDays) as $problem) {
                $lines[] = '  ! '.$problem;
            }
            if (null !== $report->issuedSerial) {
                $lines[] = '  New certificate: serial '.$report->issuedSerial;
            }
            if (null !== $report->reason) {
                $lines[] = '  Renewal: '.$report->reason.(null !== $report->renewAt ? ' (due '.$report->renewAt->format('Y-m-d').')' : '');
            }
            if (null !== $report->explanationUrl) {
                $lines[] = '  The CA\'s explanation: '.$report->explanationUrl;
            }
            foreach ($report->notes as $note) {
                $lines[] = '  - '.$note;
            }
            foreach ($report->targets as $target) {
                $lines[] = '  * '.$target->label;
                $probe = $target->probe;
                $certificate = $probe?->certificate;
                if (null !== $probe && null !== $certificate) {
                    $lines[] = \sprintf(
                        '      serves %s, serial %s, issued by %s, expires %s (%.1f days)%s',
                        $certificate->subject,
                        $certificate->serial,
                        $certificate->issuer,
                        $certificate->notAfter->format('Y-m-d'),
                        $certificate->remainingDays($now),
                        $probe->trusted ? '' : ' - NOT TRUSTED',
                    );
                } elseif (null !== $probe) {
                    $lines[] = '      could not read the certificate: '.($probe->error ?? 'unknown error');
                }
                if (null !== $target->action) {
                    $lines[] = '      '.$target->action;
                }
            }
            $lines[] = '';
        }

        return implode("\n", $lines);
    }
}
