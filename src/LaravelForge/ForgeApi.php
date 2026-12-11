<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use TorfsIct\Acme\Util\ApiException;

/**
 * What the provisioner needs from Forge, from either API: the organization
 * API (/api/orgs/{organization}) or the legacy per-site API (/api/v1).
 */
interface ForgeApi
{
    /**
     * @throws ApiException
     */
    public function server(int $server): ForgeServer;

    /**
     * @return list<ForgeServer>
     *
     * @throws ApiException
     */
    public function servers(): array;

    /**
     * @return list<ForgeSite>
     *
     * @throws ApiException
     */
    public function sites(int $server): array;

    /**
     * Where a site's certificates for $domain live: the organization API
     * keeps them per domain record (it fails when the site has no such
     * record), the legacy API per site.
     *
     * @throws ApiException
     */
    public function certificates(int $server, int $site, string $domain): ForgeSiteCertificates;
}
