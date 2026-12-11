<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

interface CertificateProbe
{
    /**
     * @param string|null $connectTo IP or host to connect to instead of $host (SNI stays $host)
     */
    public function probe(string $host, ?string $connectTo = null, int $port = 443): ProbeResult;
}
