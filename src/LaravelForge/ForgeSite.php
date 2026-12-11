<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

final readonly class ForgeSite
{
    public function __construct(
        public int $id,
        public int $serverId,
        public string $name,
    ) {
    }
}
