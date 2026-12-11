<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;
use TorfsIct\Acme\Renewal\Store\AcmeAccountStore;
use TorfsIct\Acme\Security\SecretCipher;

/**
 * Hands out ACME clients bound to a registered account: the key is created
 * on first use and the account registered (with the provider's EAB
 * credentials) when it isn't yet, or no longer matches: another directory,
 * or EAB credentials that were regenerated.
 *
 * Clients are kept per account object, so keep one AcmeAccounts per run.
 */
final class AcmeAccounts implements AcmeAccountResolver
{
    /** @var \WeakMap<AcmeAccount, AcmeClient> */
    private \WeakMap $clients;

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly AcmeProviderLocator $providers,
        private readonly AcmeAccountStore $store,
        private readonly SecretCipher $cipher,
    ) {
        $this->clients = new \WeakMap();
    }

    public function client(AcmeAccount $account): AcmeClient
    {
        if (isset($this->clients[$account])) {
            return $this->clients[$account];
        }

        $encryptedKey = $account->getEncryptedKey();
        if (null === $encryptedKey) {
            $this->store->saveKey($account, $encryptedKey = $this->cipher->encrypt(AccountKey::generate()->pem));
        }

        $provider = $this->providers->providerFor($account);
        $directoryUrl = $provider->directoryUrl();
        $client = new AcmeClient($this->http, $directoryUrl, AccountKey::fromPem($this->cipher->decrypt($encryptedKey)));
        $eab = $provider->externalAccountBinding();
        $accountUrl = $account->getAccountUrl();
        if (null !== $accountUrl && $account->isRegisteredAt($directoryUrl, $eab?->kid)) {
            $client->useAccount($accountUrl);
        } else {
            $this->store->markRegistered($account, $client->registerAccount($account->getEmail(), $eab?->kid, $eab?->hmacKey), $directoryUrl, $eab?->kid);
        }

        return $this->clients[$account] = $client;
    }

    public function directoryClient(AcmeAccount $account): AcmeClient
    {
        return $this->clients[$account] ?? new AcmeClient($this->http, $this->providers->providerFor($account)->directoryUrl(), AccountKey::generate());
    }
}
