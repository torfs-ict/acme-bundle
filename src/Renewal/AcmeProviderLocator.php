<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\AcmeProvider\AcmeProviderException;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;

/**
 * Which CA an account belongs to, configured: the application builds the
 * AcmeProvider (LetsEncrypt, GenericAcme or its own) from what it stores.
 */
interface AcmeProviderLocator
{
    /**
     * @throws AcmeProviderException when it can't be built
     */
    public function providerFor(AcmeAccount $account): AcmeProvider;
}
