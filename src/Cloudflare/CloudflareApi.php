<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Cloudflare;

/**
 * The Cloudflare API operations this package uses: DNS only (dns-01
 * challenges and other set-up records). Token permissions: Zone > Zone > Read
 * and Zone > DNS > Edit.
 */
interface CloudflareApi
{
    /**
     * @return list<string> the zone names the token can see, sorted
     */
    public function zones(): array;

    public function zoneId(string $zone): string;

    /**
     * The zone a host name belongs to: the longest suffix that is a zone in
     * the account (null: none is, or the token can't see it).
     *
     * @return array{string, string}|null [zone name, zone id]
     */
    public function zoneFor(string $host): ?array;

    /**
     * @return list<CloudflareDnsRecord>
     */
    public function dnsRecords(string $zoneId, string $type, string $name): array;

    public function createDnsRecord(string $zoneId, string $type, string $name, string $content, int $ttl = 60): CloudflareDnsRecord;

    public function updateDnsRecord(string $zoneId, string $recordId, string $type, string $name, string $content, int $ttl = 60): CloudflareDnsRecord;

    public function deleteDnsRecord(string $zoneId, string $recordId): void;
}
