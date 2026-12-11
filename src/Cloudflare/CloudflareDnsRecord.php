<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Cloudflare;

final readonly class CloudflareDnsRecord
{
    public function __construct(
        public string $id,
        public string $type,
        public string $name,
        public string $content,
        public bool $proxied,
    ) {
    }

    /**
     * TXT content without the surrounding quotes Cloudflare recommends storing it with.
     */
    public function value(): string
    {
        return 'TXT' === $this->type ? trim($this->content, '"') : rtrim($this->content, '.');
    }
}
