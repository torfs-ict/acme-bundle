<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

/**
 * A Forge API token, and the organization (the slug in
 * https://forge.laravel.com/<slug>/…) the organization API works in. The
 * legacy API doesn't need one.
 */
final readonly class ForgeCredentials
{
    public function __construct(
        #[\SensitiveParameter]
        public string $token,
        public ?string $organization = null,
    ) {
    }
}
