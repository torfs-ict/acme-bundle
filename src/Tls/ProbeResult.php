<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

/**
 * What a TLS endpoint served: the leaf certificate (when we got one at all)
 * and whether it verified against the public trust store for the host name.
 */
final readonly class ProbeResult
{
    public function __construct(
        public string $host,
        public string $address,
        public ?Certificate $certificate,
        public bool $trusted,
        public ?string $error,
    ) {
    }
}
