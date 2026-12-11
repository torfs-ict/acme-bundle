<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LetsEncrypt;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Acme\AcmeException;
use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\Util\ApiException;

/**
 * Free DV certificates from Let's Encrypt, validated through a challenge
 * provider, with profiles such as shortlived (6 days). No EAB.
 *
 * Staging has higher rate limits, but its certificates don't chain to a
 * trusted root: the renewal engine issues them, and then refuses to install
 * a chain that doesn't verify.
 */
final readonly class LetsEncrypt implements AcmeProvider
{
    public const string PRODUCTION_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';
    public const string STAGING_DIRECTORY = 'https://acme-staging-v02.api.letsencrypt.org/directory';

    private function __construct(
        private bool $staging,
    ) {
    }

    public static function production(): self
    {
        return new self(false);
    }

    public static function staging(): self
    {
        return new self(true);
    }

    public function isStaging(): bool
    {
        return $this->staging;
    }

    public function directoryUrl(): string
    {
        return $this->staging ? self::STAGING_DIRECTORY : self::PRODUCTION_DIRECTORY;
    }

    public function externalAccountBinding(): ?ExternalAccountBinding
    {
        return null;
    }

    /**
     * Loads the directory, for a "test connection" button.
     *
     * @return string what was found, e.g. "The production directory answers; profiles: classic, shortlived."
     *
     * @throws ApiException
     */
    public function check(HttpClientInterface $http): string
    {
        try {
            $acme = new AcmeClient($http, $this->directoryUrl(), AccountKey::generate());
            $acme->checkDirectory();
            $profiles = $acme->profiles();
        } catch (AcmeException $e) {
            throw new ApiException($e->getMessage(), 0, $e);
        }

        $environment = $this->staging ? 'staging' : 'production';

        return [] === $profiles
            ? \sprintf('The %s directory answers.', $environment)
            : \sprintf('The %s directory answers; profiles: %s.', $environment, implode(', ', array_keys($profiles)));
    }
}
