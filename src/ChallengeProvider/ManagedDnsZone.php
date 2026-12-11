<?php

declare(strict_types=1);

namespace TorfsIct\Acme\ChallengeProvider;

use TorfsIct\Acme\Util\ApiException;

/**
 * A DNS zone together with the record manager that manages it, so other
 * code can read and write its records without knowing whose it is.
 */
final readonly class ManagedDnsZone
{
    public function __construct(
        public string $zone,
        /** e.g. "Cloudflare (production)", for reports */
        public string $managedBy,
        private DnsRecordManager $manager,
    ) {
    }

    /**
     * @return list<DnsRecord>
     *
     * @throws ApiException
     */
    public function records(string $type, string $name): array
    {
        return $this->manager->records($this->zone, $type, $name);
    }

    /**
     * @throws ApiException
     */
    public function putRecord(string $type, string $name, string $value, int $ttl, ?DnsRecord $existing = null): DnsRecord
    {
        return $this->manager->putRecord($this->zone, $type, $name, $value, $ttl, $existing);
    }
}
