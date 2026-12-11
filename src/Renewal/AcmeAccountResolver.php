<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\AcmeProvider\AcmeProviderException;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;

/**
 * Hands the renewal engine ACME clients for an account. AcmeAccounts is the
 * implementation that ships; implement this only to do it differently.
 */
interface AcmeAccountResolver
{
    /**
     * A client bound to the registered account, registering it first when needed.
     *
     * @throws AcmeProviderException when the provider can't hand out what registering needs
     */
    public function client(AcmeAccount $account): AcmeClient;

    /**
     * A client for the account's CA that isn't bound to an account: enough for
     * the directory and ARI lookups, and it never registers anything.
     *
     * @throws AcmeProviderException
     */
    public function directoryClient(AcmeAccount $account): AcmeClient;
}
