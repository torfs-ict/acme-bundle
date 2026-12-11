<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * The CA's suggested renewal window for one certificate (ARI, RFC 9773).
 */
final readonly class RenewalInfo
{
    public function __construct(
        public \DateTimeImmutable $start,
        public \DateTimeImmutable $end,
        public ?string $explanationUrl = null,
    ) {
    }

    public function isDue(\DateTimeImmutable $now): bool
    {
        return $now >= $this->start;
    }
}
