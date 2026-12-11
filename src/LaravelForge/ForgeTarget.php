<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

/**
 * One place on Forge a certificate goes: a site on a server (a load balancer
 * is a site too), and the API it is reached through.
 */
final readonly class ForgeTarget
{
    public function __construct(
        public int $server,
        public int $site,
        /** The site's domain record the certificate goes on, and the name checked over TLS. Default: the certificate's first domain. */
        public ?string $domain = null,
        /** Where to check what's served. Default: the server's IP address. */
        public ?string $connectTo = null,
        public ForgeApiVersion $api = ForgeApiVersion::Organization,
    ) {
    }
}
