<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

final readonly class Challenge
{
    public function __construct(
        public string $type,
        public string $url,
        public ?string $token,
        public string $status,
    ) {
    }
}
