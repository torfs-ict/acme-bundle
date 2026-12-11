<?php

declare(strict_types=1);

namespace TorfsIct\Acme\GenericAcme;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Acme\AcmeException;
use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\Util\ApiException;

/**
 * Any certificate authority that speaks ACME, by its directory URL (e.g.
 * ZeroSSL, or Pebble in tests), with optional External Account Binding.
 */
final readonly class GenericAcme implements AcmeProvider
{
    public function __construct(
        private string $directoryUrl,
        private ?ExternalAccountBinding $eab = null,
    ) {
    }

    public function directoryUrl(): string
    {
        return $this->directoryUrl;
    }

    public function externalAccountBinding(): ?ExternalAccountBinding
    {
        return $this->eab;
    }

    /**
     * Loads the directory, for a "test connection" button: refuses JSON that
     * isn't an ACME directory, and says whether the CA requires EAB.
     *
     * @return string what was found, e.g. "The directory answers; it requires External Account Binding."
     *
     * @throws ApiException
     */
    public function check(HttpClientInterface $http): string
    {
        try {
            $acme = new AcmeClient($http, $this->directoryUrl, AccountKey::generate());
            $acme->checkDirectory();
            $required = $acme->externalAccountRequired();
            $profiles = $acme->profiles();
        } catch (AcmeException $e) {
            throw new ApiException($e->getMessage(), 0, $e);
        }

        $found = array_filter([
            $required ? 'it requires External Account Binding' : null,
            [] === $profiles ? null : 'profiles: '.implode(', ', array_keys($profiles)),
        ]);

        return [] === $found ? 'The directory answers.' : 'The directory answers; '.implode('; ', $found).'.';
    }
}
