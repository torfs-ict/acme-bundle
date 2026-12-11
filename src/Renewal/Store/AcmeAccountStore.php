<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

/**
 * Persists what AcmeAccounts changes about an account. Every method stores
 * durably before it returns, and the account reflects the change afterwards.
 */
interface AcmeAccountStore
{
    public function saveKey(AcmeAccount $account, string $encryptedKey): void;

    public function markRegistered(AcmeAccount $account, string $accountUrl, string $directoryUrl, ?string $eabKid): void;
}
