<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Util\ApiException;
use TorfsIct\Acme\Util\Data;

/**
 * Forge's legacy API (https://forge.laravel.com/api/v1), where certificates
 * hang off the site itself rather than off a domain record. Forge marks it
 * deprecated, but it still serves it.
 *
 * Its documentation shows an installed certificate's progress only as
 * request_status ("creating", "created"), and a `status` for some types: a
 * `status` is used when present, otherwise "created" counts as installed.
 */
final readonly class ForgeLegacyClient implements ForgeApi
{
    public const string BASE_URL = 'https://forge.laravel.com/api/v1';

    private ForgeHttp $forge;

    public function __construct(
        HttpClientInterface $http,
        #[\SensitiveParameter]
        string $token,
    ) {
        $this->forge = new ForgeHttp($http, $token, self::BASE_URL);
    }

    public function server(int $server): ForgeServer
    {
        return $this->forge->request('GET', \sprintf('/servers/%d', $server), read: static fn (array $data): ForgeServer => self::toServer(Data::array($data, 'server', 'Forge server')));
    }

    public function servers(): array
    {
        return $this->forge->request('GET', '/servers', read: static fn (array $data): array => array_map(self::toServer(...), Data::mapList($data, 'servers', 'Forge servers')));
    }

    public function sites(int $server): array
    {
        return $this->forge->request('GET', \sprintf('/servers/%d/sites', $server), read: static fn (array $data): array => array_map(
            static fn (array $site): ForgeSite => new ForgeSite(Data::int($site, 'id', 'Forge site'), $server, Data::string($site, 'name', 'Forge site')),
            Data::mapList($data, 'sites', 'Forge sites'),
        ));
    }

    /**
     * The site's certificates: the legacy API has no domain records, so
     * $domain only says what's checked over TLS afterwards.
     */
    public function certificates(int $server, int $site, string $domain): ForgeSiteCertificates
    {
        return new ForgeLegacySiteCertificates($this, $server, $site);
    }

    /**
     * @return list<ForgeCertificate>
     *
     * @throws ApiException
     */
    public function siteCertificates(int $server, int $site): array
    {
        return $this->forge->request('GET', \sprintf('/servers/%d/sites/%d/certificates', $server, $site), read: static fn (array $data): array => array_map(
            self::toCertificate(...),
            Data::mapList($data, 'certificates', 'Forge certificates'),
        ));
    }

    /**
     * @throws ApiException
     */
    public function certificate(int $server, int $site, int $certificate): ForgeCertificate
    {
        return $this->forge->request('GET', \sprintf('/servers/%d/sites/%d/certificates/%d', $server, $site, $certificate), read: self::readCertificate(...));
    }

    /**
     * @throws ApiException
     */
    public function installExistingCertificate(int $server, int $site, string $chainPem, #[\SensitiveParameter] string $keyPem): ForgeCertificate
    {
        return $this->forge->request('POST', \sprintf('/servers/%d/sites/%d/certificates', $server, $site), [
            'type' => 'existing',
            'key' => $keyPem,
            'certificate' => $chainPem,
        ], read: self::readCertificate(...));
    }

    /**
     * @throws ApiException
     */
    public function activateCertificate(int $server, int $site, int $certificate): void
    {
        $this->forge->request('POST', \sprintf('/servers/%d/sites/%d/certificates/%d/activate', $server, $site, $certificate));
    }

    /**
     * @throws ApiException
     */
    public function deleteCertificate(int $server, int $site, int $certificate): void
    {
        $this->forge->request('DELETE', \sprintf('/servers/%d/sites/%d/certificates/%d', $server, $site, $certificate));
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function readCertificate(array $data): ForgeCertificate
    {
        return self::toCertificate(Data::array($data, 'certificate', 'Forge certificate'));
    }

    /**
     * @param array<array-key, mixed> $server
     */
    private static function toServer(array $server): ForgeServer
    {
        return new ForgeServer(
            Data::int($server, 'id', 'Forge server'),
            Data::string($server, 'name', 'Forge server'),
            Data::optionalString($server, 'ip_address', 'Forge server'),
        );
    }

    /**
     * @param array<array-key, mixed> $certificate
     */
    private static function toCertificate(array $certificate): ForgeCertificate
    {
        $requestStatus = Data::optionalString($certificate, 'request_status', 'Forge certificate');
        $status = Data::optionalString($certificate, 'status', 'Forge certificate') ?? match ($requestStatus) {
            'created' => 'installed',
            null => 'installing',
            default => $requestStatus,
        };

        return new ForgeCertificate(
            Data::int($certificate, 'id', 'Forge certificate'),
            Data::optionalString($certificate, 'type', 'Forge certificate') ?? (Data::bool($certificate, 'existing', 'Forge certificate', false) ? 'existing' : 'new'),
            $status,
            $requestStatus,
            Data::bool($certificate, 'active', 'Forge certificate', false),
        );
    }
}
