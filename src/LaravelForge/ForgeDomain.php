<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

final readonly class ForgeDomain
{
    public function __construct(
        public int $id,
        public string $name,
        public string $type,
        public string $status,
    ) {
    }
}
