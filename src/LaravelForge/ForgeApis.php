<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use Symfony\Component\Clock\ClockInterface;
use Symfony\Component\Clock\NativeClock;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Builds Forge API clients and provisioners on the application's HTTP client.
 */
final readonly class ForgeApis
{
    public function __construct(
        private HttpClientInterface $http,
        private ClockInterface $clock = new NativeClock(),
    ) {
    }

    /**
     * @throws \InvalidArgumentException for the organization API without an organization
     */
    public function for(ForgeCredentials $credentials, ForgeApiVersion $version = ForgeApiVersion::Organization): ForgeApi
    {
        return match ($version) {
            ForgeApiVersion::Organization => new ForgeOrganizationClient(
                $this->http,
                $credentials->token,
                $credentials->organization ?? throw new \InvalidArgumentException('The Forge organization API needs the organization.'),
            ),
            ForgeApiVersion::Legacy => new ForgeLegacyClient($this->http, $credentials->token),
        };
    }

    /**
     * The provisioner for a target, through the API the target names.
     *
     * @throws \InvalidArgumentException for the organization API without an organization
     */
    public function provisioner(ForgeCredentials $credentials, ForgeTarget $target, int $timeoutSeconds = 180): LaravelForge
    {
        return new LaravelForge($this->for($credentials, $target->api), $target, $this->clock, $timeoutSeconds);
    }
}
