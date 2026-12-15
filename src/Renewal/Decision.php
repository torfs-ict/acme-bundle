<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

final readonly class Decision
{
    public function __construct(
        public bool $due,
        public string $reason,
        public ?\DateTimeImmutable $renewAt,
        /** The CA's explanation when ARI decides (RFC 9773 explanationURL), usually for an incident. */
        public ?string $explanationUrl = null,
    ) {
    }
}
