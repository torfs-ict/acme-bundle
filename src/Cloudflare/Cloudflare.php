<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Cloudflare;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\ChallengeProvider\ChallengeProvider;
use TorfsIct\Acme\ChallengeProvider\DnsRecord;
use TorfsIct\Acme\ChallengeProvider\DnsRecordManager;
use TorfsIct\Acme\Util\ApiException;

/**
 * DNS hosted at Cloudflare, for one API token: answers dns-01 challenges and
 * manages set-up records in the zones the token can see.
 *
 * The token needs Zone → Zone → Read and Zone → DNS → Edit, limited to the
 * zones involved.
 */
final readonly class Cloudflare implements ChallengeProvider, DnsRecordManager
{
    public function __construct(
        private CloudflareApi $api,
    ) {
    }

    public static function withToken(HttpClientInterface $http, #[\SensitiveParameter] string $token): self
    {
        return new self(new CloudflareClient($http, $token));
    }

    /**
     * Lists the zones the token can see, for a "test connection" button.
     *
     * @throws ApiException
     */
    public function check(): string
    {
        $zones = $this->api->zones();

        return [] === $zones
            ? 'The token works, but it can\'t see any zone.'
            : \sprintf('%d zone%s: %s', \count($zones), 1 === \count($zones) ? '' : 's', implode(', ', $zones));
    }

    public function supports(string $domain): bool
    {
        return null !== $this->api->zoneFor(self::baseDomain($domain));
    }

    public function presentDns01(string $domain, string $value): string
    {
        $name = '_acme-challenge.'.self::baseDomain($domain);
        [, $zoneId] = $this->api->zoneFor($name) ?? throw new ApiException(\sprintf('No Cloudflare zone found for %s (or the token has no access to it).', $name));

        return $zoneId.'/'.$this->api->createDnsRecord($zoneId, 'TXT', $name, $value)->id;
    }

    public function cleanupDns01(string $domain, string $handle): void
    {
        [$zoneId, $recordId] = explode('/', $handle, 2) + [1 => ''];
        $this->api->deleteDnsRecord($zoneId, $recordId);
    }

    public function zoneFor(string $host): ?string
    {
        return $this->api->zoneFor(ltrim($host, '*.'))[0] ?? null;
    }

    public function records(string $zone, string $type, string $name): array
    {
        return array_map(
            static fn (CloudflareDnsRecord $record): DnsRecord => new DnsRecord($record->id, $record->type, $record->name, $record->value()),
            $this->api->dnsRecords($this->api->zoneId($zone), $type, $name),
        );
    }

    public function putRecord(string $zone, string $type, string $name, string $value, int $ttl, ?DnsRecord $existing = null): DnsRecord
    {
        $zoneId = $this->api->zoneId($zone);
        $record = null === $existing
            ? $this->api->createDnsRecord($zoneId, $type, $name, $value, $ttl)
            : $this->api->updateDnsRecord($zoneId, $existing->id, $type, $name, $value, $ttl);

        return new DnsRecord($record->id, $record->type, $record->name, $record->value());
    }

    private static function baseDomain(string $domain): string
    {
        // A wildcard's challenge lives at the base name (RFC 8555 §8.4).
        return str_starts_with($domain, '*.') ? substr($domain, 2) : $domain;
    }
}
