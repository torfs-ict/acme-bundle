<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

final readonly class IssuedCertificate
{
    /**
     * @param string $chainPem leaf first, then intermediates
     */
    public function __construct(
        public string $chainPem,
        public string $keyPem,
    ) {
    }
}
