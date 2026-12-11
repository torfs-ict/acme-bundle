<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Tls\ProbeResult;

/**
 * What one install target serves after the run, plus what was done to it.
 */
final readonly class TargetStatus
{
    public function __construct(
        public string $label,
        public ?ProbeResult $probe,
        public ?string $action,
        public ?string $error,
    ) {
    }

    public function daysLeft(\DateTimeImmutable $now): ?float
    {
        return $this->probe?->certificate?->remainingDays($now);
    }
}
