<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\ChallengeProvider\ChallengeProvider;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;

/**
 * The first of the given challenge providers whose DNS covers the domain,
 * whatever the certificate.
 */
final readonly class ChallengeProviderList implements ChallengeProviderLocator
{
    /** @var list<ChallengeProvider> */
    private array $providers;

    public function __construct(ChallengeProvider ...$providers)
    {
        $this->providers = array_values($providers);
    }

    public function providerFor(ManagedCertificate $certificate, string $domain): ?ChallengeProvider
    {
        return array_find($this->providers, static fn (ChallengeProvider $provider): bool => $provider->supports($domain));
    }
}
