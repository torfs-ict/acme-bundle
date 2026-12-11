<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Acme\Dns01Solver;
use TorfsIct\Acme\ChallengeProvider\ChallengeProvider;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;
use TorfsIct\Acme\Util\ApiException;

/**
 * dns-01 for one certificate's order: publishes through the challenge
 * provider that covers each domain, then waits until public DNS serves it.
 */
final class Dns01ChallengeSolver implements Dns01Solver
{
    /** @var array<string, array{ChallengeProvider, string}> "domain|value" => provider, handle */
    private array $published = [];

    public function __construct(
        private readonly ManagedCertificate $certificate,
        private readonly ChallengeProviderLocator $providers,
        private readonly PropagationWaiter $propagation,
        private readonly int $propagationTimeoutSeconds = 300,
    ) {
    }

    public function present(string $domain, string $value): void
    {
        $provider = $this->providers->providerFor($this->certificate, $domain)
            ?? throw new ApiException(\sprintf('No challenge provider covers %s: configure one (e.g. Cloudflare) whose DNS holds that domain.', $domain));

        $this->published[$domain.'|'.$value] = [$provider, $provider->presentDns01($domain, $value)];

        $name = '_acme-challenge.'.(str_starts_with($domain, '*.') ? substr($domain, 2) : $domain);
        $problem = $this->propagation->waitFor($name, 'TXT', $value, $this->propagationTimeoutSeconds);
        if (null !== $problem) {
            // The issuer only cleans up what was presented successfully.
            try {
                $this->cleanup($domain, $value);
            } catch (\Throwable) {
                // A leftover TXT record is harmless; report the real problem.
            }
            throw new \RuntimeException($problem);
        }
    }

    public function cleanup(string $domain, string $value): void
    {
        $published = $this->published[$domain.'|'.$value] ?? null;
        if (null === $published) {
            return;
        }
        [$provider, $handle] = $published;
        $provider->cleanupDns01($domain, $handle);
        unset($this->published[$domain.'|'.$value]);
    }
}
