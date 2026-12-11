<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Util\ApiException;
use TorfsIct\Acme\Util\Data;

/**
 * Forge's organization API (JSON:API, https://forge.laravel.com/api/orgs/{organization}),
 * where certificates hang off a site's domain records. The token needs the
 * server:view, site:meta and site:manage-ssl scopes.
 */
final readonly class ForgeOrganizationClient implements ForgeApi
{
    public const string BASE_URL = 'https://forge.laravel.com/api/orgs/';

    private ForgeHttp $forge;

    public function __construct(
        HttpClientInterface $http,
        #[\SensitiveParameter]
        string $token,
        string $organization,
    ) {
        $this->forge = new ForgeHttp($http, $token, self::BASE_URL.rawurlencode($organization));
    }

    public function server(int $server): ForgeServer
    {
        return $this->forge->request('GET', \sprintf('/servers/%d', $server), read: static fn (array $data): ForgeServer => self::toServer(Data::array($data, 'data', 'Forge server')));
    }

    public function servers(): array
    {
        return $this->paginate('/servers', self::toServer(...));
    }

    /**
     * Per server: the org-wide /sites list leaves out the server relationship
     * unless it's included explicitly.
     */
    public function sites(int $server): array
    {
        return $this->paginate(\sprintf('/servers/%d/sites', $server), static fn (array $site): ForgeSite => new ForgeSite(
            Data::int($site, 'id', 'Forge site'),
            $server,
            Data::string(Data::array($site, 'attributes', 'Forge site'), 'name', 'Forge site'),
        ));
    }

    /**
     * @return list<ForgeDomain>
     *
     * @throws ApiException
     */
    public function domains(int $server, int $site): array
    {
        return $this->paginate(\sprintf('/servers/%d/sites/%d/domains', $server, $site), static function (array $domain): ForgeDomain {
            $attributes = Data::array($domain, 'attributes', 'Forge domain');

            return new ForgeDomain(
                Data::int($domain, 'id', 'Forge domain'),
                Data::string($attributes, 'name', 'Forge domain'),
                Data::string($attributes, 'type', 'Forge domain'),
                Data::string($attributes, 'status', 'Forge domain'),
            );
        });
    }

    public function certificates(int $server, int $site, string $domain): ForgeSiteCertificates
    {
        foreach ($this->domains($server, $site) as $record) {
            if (0 === strcasecmp($record->name, $domain)) {
                return new ForgeDomainCertificates($this, $server, $site, $record->id);
            }
        }

        throw new ApiException(\sprintf('Forge site %d on server %d has no domain %s; set the install target\'s domain to one of its domains.', $site, $server, $domain));
    }

    /**
     * @return list<ForgeCertificate>
     *
     * @throws ApiException
     */
    public function domainCertificates(int $server, int $site, int $domain): array
    {
        return $this->paginate(\sprintf('/servers/%d/sites/%d/domains/%d/certificates', $server, $site, $domain), self::toCertificate(...));
    }

    /**
     * @throws ApiException
     */
    public function certificate(int $server, int $site, int $domain, int $certificate): ForgeCertificate
    {
        $path = \sprintf('/servers/%d/sites/%d/domains/%d/certificates/%d', $server, $site, $domain, $certificate);

        return $this->forge->request('GET', $path, read: self::readCertificate(...));
    }

    /**
     * @throws ApiException
     */
    public function installExistingCertificate(int $server, int $site, int $domain, string $chainPem, #[\SensitiveParameter] string $keyPem, bool $enable): ForgeCertificate
    {
        return $this->forge->request('POST', \sprintf('/servers/%d/sites/%d/domains/%d/certificates', $server, $site, $domain), [
            'type' => 'existing',
            'enable' => $enable,
            'existing' => ['certificate' => $chainPem, 'key' => $keyPem],
        ], read: self::readCertificate(...));
    }

    /**
     * @throws ApiException
     */
    public function enableCertificate(int $server, int $site, int $domain, int $certificate): void
    {
        $this->forge->request('POST', \sprintf('/servers/%d/sites/%d/domains/%d/certificates/%d/actions', $server, $site, $domain, $certificate), ['action' => 'enable']);
    }

    /**
     * @throws ApiException
     */
    public function deleteCertificate(int $server, int $site, int $domain, int $certificate): void
    {
        $this->forge->request('DELETE', \sprintf('/servers/%d/sites/%d/domains/%d/certificates/%d', $server, $site, $domain, $certificate));
    }

    /**
     * @template T
     *
     * @param \Closure(array<array-key, mixed>): T $item
     *
     * @return list<T>
     */
    private function paginate(string $path, \Closure $item): array
    {
        $items = [];
        $cursor = null;
        do {
            $query = ['page[size]' => 100] + (null === $cursor ? [] : ['page[cursor]' => $cursor]);
            [$page, $cursor] = $this->forge->request('GET', $path, null, $query, static fn (array $data): array => [
                array_map($item, Data::mapList($data, 'data', 'Forge '.$path)),
                Data::optionalString(Data::optionalArray($data, 'meta', 'Forge '.$path), 'next_cursor', 'Forge '.$path),
            ]);
            array_push($items, ...$page);
        } while (null !== $cursor);

        return $items;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function readCertificate(array $data): ForgeCertificate
    {
        return self::toCertificate(Data::array($data, 'data', 'Forge certificate'));
    }

    /**
     * @param array<array-key, mixed> $server
     */
    private static function toServer(array $server): ForgeServer
    {
        $attributes = Data::array($server, 'attributes', 'Forge server');

        return new ForgeServer(
            Data::int($server, 'id', 'Forge server'),
            Data::string($attributes, 'name', 'Forge server'),
            Data::optionalString($attributes, 'ip_address', 'Forge server'),
        );
    }

    /**
     * @param array<array-key, mixed> $certificate
     */
    private static function toCertificate(array $certificate): ForgeCertificate
    {
        $attributes = Data::array($certificate, 'attributes', 'Forge certificate');

        return new ForgeCertificate(
            Data::int($certificate, 'id', 'Forge certificate'),
            Data::string($attributes, 'type', 'Forge certificate'),
            Data::string($attributes, 'status', 'Forge certificate'),
            Data::optionalString($attributes, 'request_status', 'Forge certificate'),
            Data::bool($attributes, 'active', 'Forge certificate', false),
        );
    }
}
