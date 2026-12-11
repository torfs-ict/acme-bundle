<?php

declare(strict_types=1);

namespace TorfsIct\Acme\ChallengeProvider;

use TorfsIct\Acme\Util\ApiException;

/**
 * General DNS record management, for set-up records other than challenges,
 * such as a CNAME a CA checks to pre-validate a domain. Providers that offer
 * it implement this next to ChallengeProvider; other code reaches it through
 * a DnsZoneLocator.
 */
interface DnsRecordManager
{
    /**
     * The zone a host falls in: the longest suffix this account manages.
     *
     * @throws ApiException
     */
    public function zoneFor(string $host): ?string;

    /**
     * @return list<DnsRecord>
     *
     * @throws ApiException
     */
    public function records(string $zone, string $type, string $name): array;

    /**
     * Creates the record, or updates $existing in place.
     *
     * @throws ApiException
     */
    public function putRecord(string $zone, string $type, string $name, string $value, int $ttl, ?DnsRecord $existing = null): DnsRecord;
}
