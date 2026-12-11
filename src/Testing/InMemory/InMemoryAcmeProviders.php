<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\Renewal\AcmeProviderLocator;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;

/**
 * The CA an InMemoryAcmeAccount was made with.
 */
final readonly class InMemoryAcmeProviders implements AcmeProviderLocator
{
    public function providerFor(AcmeAccount $account): AcmeProvider
    {
        return $account instanceof InMemoryAcmeAccount ? $account->provider : throw new \LogicException(\sprintf('%s only knows %s, not %s.', self::class, InMemoryAcmeAccount::class, $account::class));
    }
}
