<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\LaravelForge\ForgeCredentials;
use TorfsIct\Acme\LaravelForge\ForgeOrganizationClient;
use TorfsIct\Acme\Util\ApiException;

/**
 * Just enough of Laravel Forge, behind MockHttpClient, for the real clients
 * to install certificates: server 1 ("web-1", 192.0.2.10) with site 10
 * ("www.example.test") and the given domain records. Certificates install
 * in the background (two polls), and failures can be configured.
 *
 * Use client() as the HTTP client of a ForgeApis, or api() directly.
 */
final class FakeForgeApi
{
    public const string TOKEN = 'forge-token';
    public const string ORGANIZATION = 'acme';
    public const string SERVER_ADDRESS = '192.0.2.10';

    /** @var array<int, array{site: int, domain: int, chain: string, status: string, active: bool, polls: int}> */
    public array $certificates = [];

    /** @var list<int> */
    public array $deleted = [];

    /** @var list<string> "METHOD path" of every request, the path below the API's base URL */
    public array $requests = [];

    /** Forge ends up failing the install instead of installing. */
    public bool $failInstall = false;

    /** Forge activates what it installed by itself, as asked. */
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

    public function credentials(): ForgeCredentials
    {
        return new ForgeCredentials(self::TOKEN, self::ORGANIZATION);
    }

    public function api(): ForgeOrganizationClient
    {
        return new ForgeOrganizationClient($this->client(), self::TOKEN, self::ORGANIZATION);
    }

    /**
     * The chain nginx would serve for a domain record.
     */
    public function activeChain(int $domain): ?string
    {
        foreach ($this->certificates as $certificate) {
            if ($certificate['domain'] === $domain && $certificate['active']) {
                return $certificate['chain'];
            }
        }

        return null;
    }

    /**
     * @param array<array-key, mixed> $options
     */
    private function handle(string $method, string $url, array $options): MockResponse
    {
        $path = (string) parse_url($url, \PHP_URL_PATH);
        if (1 !== preg_match('#^/api/orgs/[^/]+(/.*)$#', $path, $m)) {
            return self::error(404, 'Not Found');
        }
        $path = $m[1];
        $this->requests[] = $method.' '.$path;

        $site = '/servers/1/sites/10';
        $domain = $site.'/domains/(\d+)';

        return match (true) {
            'GET /servers' === $method.' '.$path => $this->servers(),
            1 === preg_match('#^GET /servers/(\d+)$#', $method.' '.$path, $m) => '1' === $m[1] ? self::json(['data' => self::server()]) : self::error(404, 'Not Found'),
            1 === preg_match('#^GET /servers/(\d+)/sites$#', $method.' '.$path, $m) => $this->sites((int) $m[1]),
            'GET '.$site.'/domains' === $method.' '.$path => self::json(['data' => array_map(
                static fn (int $id, string $name): array => ['id' => $id, 'type' => 'domains', 'attributes' => ['name' => $name, 'type' => 'primary', 'status' => 'enabled']],
                array_keys($this->domains),
                $this->domains,
            ), 'meta' => ['next_cursor' => null]]),
            1 === preg_match('#^POST '.$domain.'/certificates$#', $method.' '.$path, $m) => $this->install((int) $m[1], $options),
            1 === preg_match('#^GET '.$domain.'/certificates/(\d+)$#', $method.' '.$path, $m) => $this->certificate((int) $m[2]),
            1 === preg_match('#^POST '.$domain.'/certificates/(\d+)/actions$#', $method.' '.$path, $m) => $this->enable((int) $m[2]),
            1 === preg_match('#^DELETE '.$domain.'/certificates/(\d+)$#', $method.' '.$path, $m) => $this->delete((int) $m[2]),
            default => self::error(404, 'Not Found'),
        };
    }

    private function servers(): MockResponse
    {
        if (null !== $this->serversFailure) {
            return self::failure($this->serversFailure);
        }

        return self::json(['data' => [self::server()], 'meta' => ['next_cursor' => null]]);
    }

    private function sites(int $server): MockResponse
    {
        if (null !== $this->sitesFailure) {
            return self::failure($this->sitesFailure);
        }

        return self::json(['data' => 1 === $server ? [['id' => 10, 'type' => 'sites', 'attributes' => ['name' => 'www.example.test']]] : [], 'meta' => ['next_cursor' => null]]);
    }

    /**
     * @param array<array-key, mixed> $options
     */
    private function install(int $domain, array $options): MockResponse
    {
        $body = json_decode(\is_string($options['body'] ?? null) ? $options['body'] : '', true);
        $existing = \is_array($body) ? ($body['existing'] ?? null) : null;
        if (!\is_array($body) || 'existing' !== ($body['type'] ?? null) || !\is_array($existing) || !\is_string($existing['certificate'] ?? null) || !\is_string($existing['key'] ?? null)) {
            return self::error(422, 'The given data was invalid.');
        }
        if (!isset($this->domains[$domain])) {
            return self::error(404, 'Not Found');
        }
        if (null !== $this->duringInstall) {
            ($this->duringInstall)();
        }

        $id = $this->nextId++;
        $this->certificates[$id] = ['site' => 10, 'domain' => $domain, 'chain' => $existing['certificate'], 'status' => 'installing', 'active' => false, 'polls' => 0];

        return self::json(['data' => $this->certificateBody($id, 'creating')], 201);
    }

    private function certificate(int $id): MockResponse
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

        return self::json(['data' => $this->certificateBody($id, 'created')]);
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

    private function activate(int $id): void
    {
        foreach ($this->certificates as $otherId => $certificate) {
            if ($certificate['domain'] === $this->certificates[$id]['domain']) {
                $this->certificates[$otherId]['active'] = $otherId === $id;
            }
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function certificateBody(int $id, string $requestStatus): array
    {
        $certificate = $this->certificates[$id];

        return ['id' => $id, 'type' => 'certificates', 'attributes' => [
            'type' => 'existing',
            'status' => $certificate['status'],
            'request_status' => $requestStatus,
            'active' => $certificate['active'],
        ]];
    }

    /**
     * @return array<string, mixed>
     */
    private static function server(): array
    {
        return ['id' => 1, 'type' => 'servers', 'attributes' => ['name' => 'web-1', 'ip_address' => self::SERVER_ADDRESS]];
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
