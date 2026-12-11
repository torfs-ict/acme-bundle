<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

/**
 * A certificate just issued, for the store to keep as a CertificateVersion.
 */
final readonly class NewVersion
{
    public function __construct(
        public string $serial,
        public \DateTimeImmutable $notBefore,
        public \DateTimeImmutable $notAfter,
        public string $chainPem,
        public string $encryptedKey,
        public \DateTimeImmutable $issuedAt,
        public ?string $chainProblem,
    ) {
    }
}
