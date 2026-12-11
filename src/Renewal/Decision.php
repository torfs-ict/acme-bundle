<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

final readonly class Decision
{
    public function __construct(
        public bool $due,
        public string $reason,
        public ?\DateTimeImmutable $renewAt,
    ) {
    }
}
