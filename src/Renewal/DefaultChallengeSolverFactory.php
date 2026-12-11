<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Acme\Dns01Solver;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;

/**
 * Solves dns-01 through the located challenge provider, waiting until public
 * DNS serves each record.
 */
final readonly class DefaultChallengeSolverFactory implements ChallengeSolverFactory
{
    public function __construct(
        private ChallengeProviderLocator $providers,
        private PropagationWaiter $propagation,
        private int $propagationTimeoutSeconds = 300,
    ) {
    }

    public function forCertificate(ManagedCertificate $certificate): Dns01Solver
    {
        return new Dns01ChallengeSolver($certificate, $this->providers, $this->propagation, $this->propagationTimeoutSeconds);
    }
}
