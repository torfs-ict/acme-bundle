<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * Publishes and removes the _acme-challenge TXT records dns-01 needs.
 */
interface Dns01Solver
{
    /**
     * Creates the TXT record and returns once public DNS serves it.
     */
    public function present(string $domain, string $value): void;

    public function cleanup(string $domain, string $value): void;
}
