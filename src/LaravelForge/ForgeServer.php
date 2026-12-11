<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

final readonly class ForgeServer
{
    public function __construct(
        public int $id,
        public string $name,
        public ?string $ipAddress,
    ) {
    }
}
