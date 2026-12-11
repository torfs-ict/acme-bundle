<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use TorfsIct\Acme\Tls\Certificate;
use TorfsIct\Acme\Tls\CertificateProbe;
use TorfsIct\Acme\Tls\ChainVerifier;
use TorfsIct\Acme\Tls\ProbeResult;

/**
 * Serves whatever the closure returns for a host/address: a PEM chain, or null
 * for a connection failure. Served chains are trusted, unless a verifier
 * says otherwise.
 */
final readonly class FakeProbe implements CertificateProbe
{
    /**
     * @param \Closure(string, ?string): ?string $served
     */
    public function __construct(
        private \Closure $served,
        private ?ChainVerifier $verifier = null,
    ) {
    }

    public function probe(string $host, ?string $connectTo = null, int $port = 443): ProbeResult
    {
        $chain = ($this->served)($host, $connectTo);
        if (null === $chain) {
            return new ProbeResult($host, $connectTo ?? $host, null, false, 'connection refused');
        }

        $problem = $this->verifier?->problem($chain);

        return new ProbeResult($host, $connectTo ?? $host, Certificate::fromPem($chain), null === $problem, $problem);
    }
}
