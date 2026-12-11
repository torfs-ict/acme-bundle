<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

final readonly class ForgeCertificate
{
    public function __construct(
        public int $id,
        public string $type,
        public string $status,
        public ?string $requestStatus,
        public bool $active,
    ) {
    }

    public function isFailed(): bool
    {
        return str_starts_with($this->status, 'failed');
    }

    public function isInstalled(): bool
    {
        return 'installed' === $this->status;
    }
}
