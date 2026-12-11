<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

/**
 * Which Forge API a target is reached through.
 */
enum ForgeApiVersion: string
{
    /** /api/orgs/{organization}: certificates per domain record. */
    case Organization = 'organization';

    /** /api/v1, deprecated by Forge but still served: certificates per site. */
    case Legacy = 'legacy';
}
