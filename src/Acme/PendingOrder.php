<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * An order that was placed but hasn't produced a certificate yet, with the key
 * its CSR is (or will be) for. Persisted before anything else happens, so a
 * later run resumes it instead of placing - and maybe paying for - a new one.
 */
final readonly class PendingOrder
{
    public function __construct(
        public string $orderUrl,
        public string $keyPem,
        public \DateTimeImmutable $createdAt,
    ) {
    }
}
