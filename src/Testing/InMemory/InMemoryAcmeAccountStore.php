<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\Renewal\Store\AcmeAccount;
use TorfsIct\Acme\Renewal\Store\AcmeAccountStore;

/**
 * Keeps account changes on InMemoryAcmeAccount objects, and lists every call
 * in $journal.
 */
final class InMemoryAcmeAccountStore implements AcmeAccountStore
{
    /** @var list<string> */
    public array $journal = [];

    public function saveKey(AcmeAccount $account, string $encryptedKey): void
    {
        self::inMemory($account)->encryptedKey = $encryptedKey;
        $this->journal[] = 'saveKey '.$account->getName();
    }

    public function markRegistered(AcmeAccount $account, string $accountUrl, string $directoryUrl, ?string $eabKid): void
    {
        $account = self::inMemory($account);
        $account->accountUrl = $accountUrl;
        $account->registeredDirectoryUrl = $directoryUrl;
        $account->registeredEabKid = $eabKid;
        $this->journal[] = \sprintf('markRegistered %s %s', $account->getName(), $accountUrl);
    }

    private static function inMemory(AcmeAccount $account): InMemoryAcmeAccount
    {
        return $account instanceof InMemoryAcmeAccount ? $account : throw new \LogicException(\sprintf('%s only stores %s, not %s.', self::class, InMemoryAcmeAccount::class, $account::class));
    }
}
