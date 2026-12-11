<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Builds Forge API clients on the application's HTTP client.
 */
final readonly class ForgeApis
{
    public function __construct(
        private HttpClientInterface $http,
    ) {
    }

    public function for(ForgeCredentials $credentials): ForgeApi
    {
        return new ForgeOrganizationClient($this->http, $credentials->token, $credentials->organization);
    }
}
