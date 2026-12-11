<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Acme\Dns01Solver;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;

/**
 * The dns-01 solver for one certificate's order. DefaultChallengeSolverFactory
 * is the implementation that ships.
 */
interface ChallengeSolverFactory
{
    public function forCertificate(ManagedCertificate $certificate): Dns01Solver;
}
