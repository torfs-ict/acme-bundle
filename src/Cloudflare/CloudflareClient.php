<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Cloudflare;

use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpException;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Util\ApiException;
use TorfsIct\Acme\Util\Data;

final class CloudflareClient implements CloudflareApi
{
    private const string BASE_URL = 'https://api.cloudflare.com/client/v4';

    /** @var array<string, string|false> zone name => id, false when it isn't a zone */
    private array $zones = [];

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly string $token,
    ) {
    }

    public function zones(): array
    {
        $names = [];
        for ($page = 1;; ++$page) {
            $batch = $this->request('GET', '/zones', null, ['per_page' => 50, 'page' => $page], static fn (mixed $result): array => array_map(
                static fn (array $zone): string => Data::string($zone, 'name', 'Cloudflare zone'),
                self::list($result),
            ));
            $names = [...$names, ...$batch];
            if (\count($batch) < 50) {
                break;
            }
        }
        sort($names);

        return $names;
    }

    public function zoneId(string $zone): string
    {
        return $this->lookupZone($zone) ?: throw new ApiException(\sprintf('Cloudflare zone %s not found (or the token has no access to it).', $zone));
    }

    public function zoneFor(string $host): ?array
    {
        $labels = explode('.', rtrim(strtolower($host), '.'));
        while (\count($labels) >= 2) {
            $candidate = implode('.', $labels);
            $id = $this->lookupZone($candidate);
            if (false !== $id) {
                return [$candidate, $id];
            }
            array_shift($labels);
        }

        return null;
    }

    public function dnsRecords(string $zoneId, string $type, string $name): array
    {
        return $this->request('GET', \sprintf('/zones/%s/dns_records', $zoneId), null, ['type' => $type, 'name' => $name, 'per_page' => 100], static fn (mixed $result): array => array_map(self::toDnsRecord(...), self::list($result)));
    }

    public function createDnsRecord(string $zoneId, string $type, string $name, string $content, int $ttl = 60): CloudflareDnsRecord
    {
        return $this->request('POST', \sprintf('/zones/%s/dns_records', $zoneId), self::recordBody($type, $name, $content, $ttl), read: self::readDnsRecord(...));
    }

    public function updateDnsRecord(string $zoneId, string $recordId, string $type, string $name, string $content, int $ttl = 60): CloudflareDnsRecord
    {
        return $this->request('PUT', \sprintf('/zones/%s/dns_records/%s', $zoneId, $recordId), self::recordBody($type, $name, $content, $ttl), read: self::readDnsRecord(...));
    }

    public function deleteDnsRecord(string $zoneId, string $recordId): void
    {
        $this->request('DELETE', \sprintf('/zones/%s/dns_records/%s', $zoneId, $recordId));
    }

    private function lookupZone(string $zone): string|false
    {
        if (!\array_key_exists($zone, $this->zones)) {
            $this->zones[$zone] = $this->request('GET', '/zones', null, ['name' => $zone], static function (mixed $result): string|false {
                $zones = self::list($result);

                return [] === $zones ? false : Data::string($zones[0], 'id', 'Cloudflare zone');
            });
        }

        return $this->zones[$zone];
    }

    /**
     * @return array<string, mixed>
     */
    private static function recordBody(string $type, string $name, string $content, int $ttl): array
    {
        return [
            'type' => $type,
            'name' => $name,
            // Cloudflare warns about unquoted TXT content.
            'content' => 'TXT' === $type ? '"'.trim($content, '"').'"' : $content,
            'ttl' => $ttl,
            'proxied' => false,
        ];
    }

    /**
     * Parsing happens in $read, so a malformed response fails as an
     * ApiException naming the request, like an HTTP error does.
     *
     * @template T
     *
     * @param array<string, mixed>|null $json
     * @param array<string, mixed>      $query
     * @param (\Closure(mixed): T)|null $read  gets the response's "result"
     *
     * @return ($read is null ? null : T)
     */
    private function request(string $method, string $path, ?array $json = null, array $query = [], ?\Closure $read = null): mixed
    {
        try {
            $response = $this->http->request($method, self::BASE_URL.$path, array_filter([
                'auth_bearer' => $this->token,
                'json' => $json,
                'query' => $query,
            ], static fn (mixed $value): bool => null !== $value && [] !== $value));
            $status = $response->getStatusCode();
            $data = Data::decodeJson($response->getContent(false), 'Cloudflare '.$path);

            if ($status >= 400 || true !== ($data['success'] ?? false)) {
                $errors = [];
                foreach (Data::optionalArray($data, 'errors', 'Cloudflare') as $error) {
                    $errors[] = \is_array($error) && \is_string($error['message'] ?? null) ? $error['message'] : json_encode($error, \JSON_THROW_ON_ERROR);
                }
                throw new ApiException(\sprintf('Cloudflare %s %s: HTTP %d: %s', $method, $path, $status, implode('; ', $errors) ?: 'unknown error'), $status);
            }

            return null === $read ? null : $read($data['result'] ?? null);
        } catch (HttpException|\UnexpectedValueException $e) {
            throw new ApiException(\sprintf('Cloudflare %s %s failed: %s', $method, $path, $e->getMessage()), 0, $e);
        }
    }

    /**
     * @return list<array<array-key, mixed>>
     */
    private static function list(mixed $result): array
    {
        return Data::mapList(['result' => $result], 'result', 'Cloudflare');
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function map(mixed $result): array
    {
        return Data::array(['result' => $result], 'result', 'Cloudflare');
    }

    private static function readDnsRecord(mixed $result): CloudflareDnsRecord
    {
        return self::toDnsRecord(self::map($result));
    }

    /**
     * @param array<array-key, mixed> $record
     */
    private static function toDnsRecord(array $record): CloudflareDnsRecord
    {
        return new CloudflareDnsRecord(
            Data::string($record, 'id', 'Cloudflare DNS record'),
            Data::string($record, 'type', 'Cloudflare DNS record'),
            Data::string($record, 'name', 'Cloudflare DNS record'),
            Data::string($record, 'content', 'Cloudflare DNS record'),
            Data::bool($record, 'proxied', 'Cloudflare DNS record', false),
        );
    }
}
