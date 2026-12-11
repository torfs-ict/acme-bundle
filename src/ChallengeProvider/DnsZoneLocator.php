<?php

declare(strict_types=1);

namespace TorfsIct\Acme\ChallengeProvider;

/**
 * Finds which of the application's DNS accounts manages a host. The
 * application implements it over the DnsRecordManagers it has configured.
 */
interface DnsZoneLocator
{
    /**
     * @return ManagedDnsZone|null null when none manages it
     */
    public function zoneFor(string $host): ?ManagedDnsZone;
}
