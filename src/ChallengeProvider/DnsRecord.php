<?php

declare(strict_types=1);

namespace TorfsIct\Acme\ChallengeProvider;

final readonly class DnsRecord
{
    public function __construct(
        public string $id,
        public string $type,
        public string $name,
        public string $value,
    ) {
    }
}
