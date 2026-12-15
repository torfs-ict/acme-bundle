<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

final class CertificateReport
{
    public Outcome $outcome = Outcome::Ok;
    public ?string $reason = null;
    public ?\DateTimeImmutable $renewAt = null;
    /** Why the CA moved the renewal window (ARI), when it says. */
    public ?string $explanationUrl = null;
    public ?\DateTimeImmutable $pendingSince = null;
    public ?string $issuedSerial = null;

    /** @var list<TargetStatus> */
    public array $targets = [];

    /** @var list<string> */
    public array $errors = [];

    /** @var list<string> */
    public array $notes = [];

    /**
     * @param non-empty-list<string> $domains
     */
    public function __construct(
        public readonly string $name,
        public readonly array $domains,
    ) {
    }

    public function fail(string $error): void
    {
        $this->outcome = Outcome::Failed;
        $this->errors[] = $error;
    }

    /**
     * Something a person has to look at: a failure, a served certificate that
     * is close to expiry or doesn't verify, or an order stuck for days.
     */
    public function needsAttention(\DateTimeImmutable $now, int $criticalDays): bool
    {
        return [] !== $this->problems($now, $criticalDays);
    }

    /**
     * @return list<string>
     */
    public function problems(\DateTimeImmutable $now, int $criticalDays): array
    {
        $problems = $this->errors;

        foreach ($this->targets as $target) {
            $probe = $target->probe;
            if (null === $probe) {
                continue;
            }
            $certificate = $probe->certificate;
            if (null === $certificate) {
                $problems[] = \sprintf('%s: no certificate could be read (%s)', $target->label, $probe->error ?? 'unknown error');
                continue;
            }
            if (!$probe->trusted) {
                $problems[] = \sprintf('%s: the served certificate does not verify: %s', $target->label, $probe->error ?? 'unknown error');
            }
            $days = $certificate->remainingDays($now);
            if ($days < self::criticalDaysFor($certificate->lifetimeSeconds(), $criticalDays)) {
                $problems[] = $days < 0
                    ? \sprintf('%s: the served certificate EXPIRED on %s', $target->label, $certificate->notAfter->format('Y-m-d'))
                    : \sprintf('%s: the served certificate expires in %.1f days (%s)', $target->label, $days, $certificate->notAfter->format('Y-m-d H:i T'));
            }
        }

        if (null !== $this->pendingSince && $this->pendingSince < $now->modify('-2 days')) {
            $problems[] = \sprintf('the certificate order has been pending since %s - check with the CA (for OV/EV, the organisation validation)', $this->pendingSince->format('Y-m-d H:i'));
        }

        return array_values(array_unique($problems));
    }

    /**
     * The alert threshold, capped at a sixth of the lifetime - halfway between
     * the default renewal point (a third left) and expiry - so a short-lived
     * certificate (6 days) doesn't alert for its whole life.
     */
    private static function criticalDaysFor(int $lifetimeSeconds, int $criticalDays): float
    {
        return min($criticalDays, $lifetimeSeconds / 86400 / 6);
    }
}
