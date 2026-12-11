<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Testing;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\LaravelForge\ForgeOrganizationClient;
use TorfsIct\Acme\LaravelForge\ForgeServer;
use TorfsIct\Acme\Testing\FakeForgeApi;
use TorfsIct\Acme\Util\ApiException;

final class FakeForgeApiTest extends TestCase
{
    public function testServesTheOrganizationApi(): void
    {
        $forge = new FakeForgeApi();
        $api = new ForgeApis($forge->client())->for($forge->credentials());

        self::assertInstanceOf(ForgeOrganizationClient::class, $api);
        self::assertEquals([new ForgeServer(1, 'web-1', '192.0.2.10')], $api->servers());
        self::assertSame([], $api->sites(2));
        self::assertSame(['GET /servers', 'GET /servers/2/sites'], $forge->requests);
    }

    public function testCanFailListingServers(): void
    {
        $forge = new FakeForgeApi();
        $forge->serversFailure = new ApiException('Unauthenticated.', 401);

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge GET /servers: HTTP 401: Unauthenticated.');
        $forge->api()->servers();
    }

    public function testRunsTheHookDuringAnInstall(): void
    {
        $forge = new FakeForgeApi();
        $ran = false;
        $forge->duringInstall = static function () use (&$ran): void {
            $ran = true;
        };

        $forge->api()->installExistingCertificate(1, 10, 100, 'CHAIN', 'KEY', true);

        self::assertTrue($ran);
        self::assertNull($forge->activeChain(100), 'not active until Forge has installed it');
    }

    public function testAnswers404ForWhatItDoesNotHave(): void
    {
        $forge = new FakeForgeApi();
        $api = $forge->api();
        $failures = [];
        foreach ([
            static fn () => $api->server(2),
            static fn () => $api->certificate(1, 10, 100, 1000),
            static fn () => $api->enableCertificate(1, 10, 100, 1000),
            static fn () => $api->installExistingCertificate(1, 10, 101, 'CHAIN', 'KEY', true),
            static fn () => $api->domains(1, 11),
            static fn () => $forge->client()->request('GET', 'https://forge.laravel.com/api/user')->getContent(),
        ] as $call) {
            try {
                $call();
            } catch (\Throwable $e) {
                $failures[] = $e instanceof ApiException ? $e->status : $e::class;
            }
        }

        self::assertSame([404, 404, 404, 404, 404], \array_slice($failures, 0, 5));
        self::assertCount(6, $failures, 'an unknown API is no Forge API either');
    }

    public function testRefusesAnInstallWithoutTheCertificateAndKey(): void
    {
        $forge = new FakeForgeApi();

        $response = $forge->client()->request('POST', ForgeOrganizationClient::BASE_URL.'acme/servers/1/sites/10/domains/100/certificates', ['json' => ['type' => 'existing']]);

        self::assertSame(422, $response->getStatusCode());
        self::assertSame([], $forge->certificates);
    }
}
