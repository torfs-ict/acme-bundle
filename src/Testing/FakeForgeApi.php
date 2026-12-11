<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\LaravelForge\ForgeCredentials;
use TorfsIct\Acme\LaravelForge\ForgeLegacyClient;
use TorfsIct\Acme\LaravelForge\ForgeOrganizationClient;
use TorfsIct\Acme\Util\ApiException;

/**
 * Just enough of Laravel Forge, behind MockHttpClient, for the real clients
 * to install certificates through either API: server 1 ("web-1",
 * 192.0.2.10) with site 10 ("www.example.test") and the given domain
 * records. Certificates install in the background (two polls), and failures
 * can be configured.
 *
 * The organization API (/api/orgs/{organization}) keeps certificates per
 * domain record, the legacy API (/api/v1) per site, as Forge does: one model
 * behind both, answered in each API's own JSON.
 *
 * Use client() as the HTTP client of a ForgeApis, or api()/legacyApi().
 */
final class FakeForgeApi
{
    public const string TOKEN = 'forge-token';
    public const string ORGANIZATION = 'acme';
    public const string SERVER_ADDRESS = '192.0.2.10';
    public const int SITE = 10;

    /** @var array<int, array{site: int, domain: int|null, chain: string, status: string, active: bool, polls: int}> domain null: installed through the legacy API */
    public array $certificates = [];

    /** @var list<int> */
    public array $deleted = [];

    /**
     * @var list<string> "METHOD path" of every request: the path below
     *                   /api/orgs/{organization}, or for the legacy API below
     *                   /api (so it starts with /v1)
     */
    public array $requests = [];

    /** Forge ends up failing the install instead of installing. */
    public bool $failInstall = false;

    /** Forge activates what it installed by itself. */
    public bool $activateOnInstall = true;

    /** Activating marks the certificate "failed-enabling" instead. */
    public bool $failEnable = false;

    /** Answered to deleting a certificate, when set. */
    public ?ApiException $deleteFailure = null;

    /** Answered to listing the servers, when set. */
    public ?ApiException $serversFailure = null;

    /** Answered to listing a server's sites, when set. */
    public ?ApiException $sitesFailure = null;

    /** Runs while a certificate is being installed, e.g. to break the application's storage under the run. */
    public ?\Closure $duringInstall = null;

    private int $nextId = 1000;

    /**
     * @param array<int, string> $domains domain record id => name, of site 10
     */
    public function __construct(
        private readonly array $domains = [100 => 'www.example.test'],
    ) {
    }

    public function client(): MockHttpClient
    {
        return new MockHttpClient(fn (string $method, string $url, array $options): MockResponse => $this->handle($method, $url, $options));
    }

    /**
     * The token and organization it accepts (any are, really).
     */
    public function credentials(): ForgeCredentials
    {
        return new ForgeCredentials(self::TOKEN, self::ORGANIZATION);
    }

    public function api(): ForgeOrganizationClient
    {
        return new ForgeOrganizationClient($this->client(), self::TOKEN, self::ORGANIZATION);
    }

    public function legacyApi(): ForgeLegacyClient
    {
        return new ForgeLegacyClient($this->client(), self::TOKEN);
    }

    /**
     * The chain nginx would serve for a domain record (organization API).
     */
    public function activeChain(int $domain): ?string
    {
        return $this->active(static fn (array $certificate): bool => $certificate['domain'] === $domain);
    }

    /**
     * The chain nginx would serve for a site (legacy API).
     */
    public function activeSiteChain(int $site = self::SITE): ?string
    {
        return $this->active(static fn (array $certificate): bool => null === $certificate['domain'] && $certificate['site'] === $site);
    }

    /**
     * @param array<array-key, mixed> $options
     */
    private function handle(string $method, string $url, array $options): MockResponse
    {
        $path = (string) parse_url($url, \PHP_URL_PATH);
        $body = json_decode(\is_string($options['body'] ?? null) ? $options['body'] : '', true);
        $body = \is_array($body) ? $body : [];

        if (1 === preg_match('#^/api/orgs/[^/]+(/.*)$#', $path, $m)) {
            $this->requests[] = $method.' '.$m[1];

            return $this->organization($method.' '.$m[1], $body);
        }
        if (1 === preg_match('#^/api(/v1/.*)$#', $path, $m)) {
            $this->requests[] = $method.' '.$m[1];

            return $this->legacy($method.' '.substr($m[1], 3), $body);
        }

        return self::error(404, 'Not Found');
    }

    /**
     * @param array<array-key, mixed> $body
     */
    private function organization(string $request, array $body): MockResponse
    {
        $domain = '/servers/1/sites/10/domains/(\d+)';
        $page = static fn (array $data): array => ['data' => $data, 'meta' => ['next_cursor' => null]];

        return match (true) {
            'GET /servers' === $request => $this->servers(static fn (array $server): array => $page([self::organizationServer($server)])),
            1 === preg_match('#^GET /servers/(\d+)$#', $request, $m) => '1' === $m[1] ? self::json(['data' => self::organizationServer(self::server())]) : self::error(404, 'Not Found'),
            1 === preg_match('#^GET /servers/(\d+)/sites$#', $request, $m) => $this->sites((int) $m[1], static fn (array $sites): array => $page(array_map(
                static fn (array $site): array => ['id' => $site['id'], 'type' => 'sites', 'attributes' => ['name' => $site['name']]],
                $sites,
            ))),
            'GET /servers/1/sites/10/domains' === $request => self::json($page(array_map(
                static fn (int $id, string $name): array => ['id' => $id, 'type' => 'domains', 'attributes' => ['name' => $name, 'type' => 'primary', 'status' => 'enabled']],
                array_keys($this->domains),
                $this->domains,
            ))),
            1 === preg_match('#^POST '.$domain.'/certificates$#', $request, $m) => isset($this->domains[(int) $m[1]])
                ? $this->install((int) $m[1], 'existing' === ($body['type'] ?? null) && \is_array($body['existing'] ?? null) ? $body['existing'] : [], $this->organizationCertificate(...), 201)
                : self::error(404, 'Not Found'),
            1 === preg_match('#^GET '.$domain.'/certificates/(\d+)$#', $request, $m) => $this->poll((int) $m[2], $this->organizationCertificate(...)),
            1 === preg_match('#^POST '.$domain.'/certificates/(\d+)/actions$#', $request, $m) => 'enable' === ($body['action'] ?? null) ? $this->enable((int) $m[2]) : self::error(422, 'The given data was invalid.'),
            1 === preg_match('#^DELETE '.$domain.'/certificates/(\d+)$#', $request, $m) => $this->delete((int) $m[2]),
            default => self::error(404, 'Not Found'),
        };
    }

    /**
     * @param array<array-key, mixed> $body
     */
    private function legacy(string $request, array $body): MockResponse
    {
        $site = '/servers/1/sites/10';

        return match (true) {
            'GET /servers' === $request => $this->servers(static fn (array $server): array => ['servers' => [$server]]),
            1 === preg_match('#^GET /servers/(\d+)$#', $request, $m) => '1' === $m[1] ? self::json(['server' => self::server()]) : self::error(404, 'Not Found'),
            1 === preg_match('#^GET /servers/(\d+)/sites$#', $request, $m) => $this->sites((int) $m[1], static fn (array $sites): array => ['sites' => $sites]),
            'POST '.$site.'/certificates' === $request => $this->install(null, 'existing' === ($body['type'] ?? null) ? $body : [], $this->legacyCertificate(...), 200),
            'GET '.$site.'/certificates' === $request => self::json(['certificates' => array_map(
                $this->legacyCertificateFields(...),
                array_keys(array_filter($this->certificates, static fn (array $certificate): bool => null === $certificate['domain'])),
            )]),
            1 === preg_match('#^GET '.$site.'/certificates/(\d+)$#', $request, $m) => $this->poll((int) $m[1], $this->legacyCertificate(...)),
            1 === preg_match('#^POST '.$site.'/certificates/(\d+)/activate$#', $request, $m) => $this->enable((int) $m[1]),
            1 === preg_match('#^DELETE '.$site.'/certificates/(\d+)$#', $request, $m) => $this->delete((int) $m[1]),
            default => self::error(404, 'Not Found'),
        };
    }

    /**
     * @param \Closure(array<string, mixed>): array<string, mixed> $render
     */
    private function servers(\Closure $render): MockResponse
    {
        if (null !== $this->serversFailure) {
            return self::failure($this->serversFailure);
        }

        return self::json($render(self::server()));
    }

    /**
     * @param \Closure(list<array{id: int, name: string}>): array<string, mixed> $render
     */
    private function sites(int $server, \Closure $render): MockResponse
    {
        if (null !== $this->sitesFailure) {
            return self::failure($this->sitesFailure);
        }

        return self::json($render(1 === $server ? [['id' => self::SITE, 'name' => 'www.example.test']] : []));
    }

    /**
     * @param array<array-key, mixed>             $pair   the certificate and key sent
     * @param \Closure(int): array<string, mixed> $render
     */
    private function install(?int $domain, array $pair, \Closure $render, int $status): MockResponse
    {
        if (!\is_string($pair['certificate'] ?? null) || !\is_string($pair['key'] ?? null)) {
            return self::error(422, 'The given data was invalid.');
        }
        if (null !== $this->duringInstall) {
            ($this->duringInstall)();
        }

        $id = $this->nextId++;
        $this->certificates[$id] = ['site' => self::SITE, 'domain' => $domain, 'chain' => $pair['certificate'], 'status' => 'installing', 'active' => false, 'polls' => 0];

        return self::json($render($id), $status);
    }

    /**
     * Forge installs in the background: the second look finds it done.
     *
     * @param \Closure(int): array<string, mixed> $render
     */
    private function poll(int $id, \Closure $render): MockResponse
    {
        if (!isset($this->certificates[$id])) {
            return self::error(404, 'Not Found');
        }
        $certificate = &$this->certificates[$id];
        if ('installing' === $certificate['status'] && ++$certificate['polls'] >= 2) {
            $certificate['status'] = $this->failInstall ? 'failed' : 'installed';
            if ($this->activateOnInstall && !$this->failInstall) {
                $this->activate($id);
            }
        }

        return self::json($render($id));
    }

    private function enable(int $id): MockResponse
    {
        if (!isset($this->certificates[$id])) {
            return self::error(404, 'Not Found');
        }
        if ($this->failEnable) {
            $this->certificates[$id]['status'] = 'failed-enabling';
        } else {
            $this->activate($id);
        }

        return new MockResponse('', ['http_code' => 202]);
    }

    private function delete(int $id): MockResponse
    {
        if (null !== $this->deleteFailure) {
            return self::failure($this->deleteFailure);
        }
        if (!isset($this->certificates[$id])) {
            return self::error(404, 'Not Found');
        }
        unset($this->certificates[$id]);
        $this->deleted[] = $id;

        return new MockResponse('', ['http_code' => 204]);
    }

    /**
     * Makes a certificate the active one, as switching it by hand in Forge
     * does. Only one certificate is active where it's installed: the domain
     * record, or for the legacy API the site.
     */
    public function activate(int $id): void
    {
        $activated = $this->certificates[$id];
        foreach ($this->certificates as $otherId => $certificate) {
            if ($certificate['domain'] === $activated['domain'] && $certificate['site'] === $activated['site']) {
                $this->certificates[$otherId]['active'] = $otherId === $id;
            }
        }
    }

    /**
     * @param \Closure(array{site: int, domain: int|null, chain: string, status: string, active: bool, polls: int}): bool $where
     */
    private function active(\Closure $where): ?string
    {
        foreach ($this->certificates as $certificate) {
            if ($certificate['active'] && $where($certificate)) {
                return $certificate['chain'];
            }
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    private function organizationCertificate(int $id): array
    {
        $certificate = $this->certificates[$id];

        return ['data' => ['id' => $id, 'type' => 'certificates', 'attributes' => [
            'type' => 'existing',
            'status' => $certificate['status'],
            'request_status' => 'installing' === $certificate['status'] && 0 === $certificate['polls'] ? 'creating' : 'created',
            'active' => $certificate['active'],
        ]]];
    }

    /**
     * @return array<string, mixed>
     */
    private function legacyCertificate(int $id): array
    {
        return ['certificate' => $this->legacyCertificateFields($id)];
    }

    /**
     * As the legacy documentation shows an existing certificate: its progress
     * in request_status only, no status.
     *
     * @return array<string, mixed>
     */
    private function legacyCertificateFields(int $id): array
    {
        $certificate = $this->certificates[$id];

        return [
            'id' => $id,
            'domain' => 'www.example.test',
            'request_status' => match ($certificate['status']) {
                'installing' => 'creating',
                'installed' => 'created',
                default => $certificate['status'],
            },
            'created_at' => '2026-01-01 00:00:00',
            'existing' => true,
            'active' => $certificate['active'],
        ];
    }

    /**
     * @return array{id: int, name: string, ip_address: string}
     */
    private static function server(): array
    {
        return ['id' => 1, 'name' => 'web-1', 'ip_address' => self::SERVER_ADDRESS];
    }

    /**
     * @param array<string, mixed> $server
     *
     * @return array<string, mixed>
     */
    private static function organizationServer(array $server): array
    {
        return ['id' => $server['id'], 'type' => 'servers', 'attributes' => ['name' => $server['name'], 'ip_address' => $server['ip_address']]];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function json(array $data, int $status = 200): MockResponse
    {
        return new MockResponse(json_encode($data, \JSON_THROW_ON_ERROR), ['http_code' => $status, 'response_headers' => ['Content-Type' => 'application/json']]);
    }

    private static function error(int $status, string $message): MockResponse
    {
        return self::json(['message' => $message], $status);
    }

    private static function failure(ApiException $e): MockResponse
    {
        return self::error(0 === $e->status ? 500 : $e->status, $e->getMessage());
    }
}
