<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use TorfsIct\Acme\Cloudflare\CloudflareApi;
use TorfsIct\Acme\Cloudflare\CloudflareDnsRecord;
use TorfsIct\Acme\Util\ApiException;

/**
 * An in-memory Cloudflare account holding the zones passed in.
 */
final class FakeCloudflareApi implements CloudflareApi
{
    /** @var array<string, CloudflareDnsRecord> */
    public array $records = [];

    /** @var list<string> */
    public array $calls = [];

    /** Thrown by deleteDnsRecord() when set. */
    public ?ApiException $deleteFailure = null;

    private int $nextId = 1;

    /**
     * @param list<string> $zones
     */
    public function __construct(
        private readonly array $zones = ['example.test'],
    ) {
    }

    public function zones(): array
    {
        $zones = $this->zones;
        sort($zones);

        return $zones;
    }

    public function zoneId(string $zone): string
    {
        return \in_array($zone, $this->zones, true) ? 'zone-'.$zone : throw new ApiException('zone not found');
    }

    public function zoneFor(string $host): ?array
    {
        foreach ($this->zones as $zone) {
            if ($host === $zone || str_ends_with($host, '.'.$zone)) {
                return [$zone, 'zone-'.$zone];
            }
        }

        return null;
    }

    public function dnsRecords(string $zoneId, string $type, string $name): array
    {
        return array_values(array_filter($this->records, static fn (CloudflareDnsRecord $r): bool => $r->type === $type && $r->name === $name));
    }

    public function createDnsRecord(string $zoneId, string $type, string $name, string $content, int $ttl = 60): CloudflareDnsRecord
    {
        $this->calls[] = "create {$type} {$name} {$content}";
        $record = new CloudflareDnsRecord('rec-'.$this->nextId++, $type, $name, $content, false);

        return $this->records[$record->id] = $record;
    }

    public function updateDnsRecord(string $zoneId, string $recordId, string $type, string $name, string $content, int $ttl = 60): CloudflareDnsRecord
    {
        $this->calls[] = "update {$type} {$name} {$content}";

        return $this->records[$recordId] = new CloudflareDnsRecord($recordId, $type, $name, $content, false);
    }

    public function deleteDnsRecord(string $zoneId, string $recordId): void
    {
        $this->calls[] = 'delete '.$recordId;
        if (null !== $this->deleteFailure) {
            throw $this->deleteFailure;
        }
        unset($this->records[$recordId]);
    }
}
