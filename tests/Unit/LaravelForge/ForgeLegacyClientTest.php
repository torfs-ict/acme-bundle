<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\LaravelForge;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\LaravelForge\ForgeCertificate;
use TorfsIct\Acme\LaravelForge\ForgeLegacyClient;
use TorfsIct\Acme\LaravelForge\ForgeServer;
use TorfsIct\Acme\LaravelForge\ForgeSite;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class ForgeLegacyClientTest extends TestCase
{
    private const string BASE = 'https://forge.laravel.com/api/v1';

    public function testReadsServersAndSitesWithBearerAuth(): void
    {
        $http = new ScriptedHttpClient(
            ScriptedHttpClient::json(['server' => ['id' => 7, 'name' => 'web-1', 'ip_address' => '192.0.2.10', 'is_ready' => true]]),
            ScriptedHttpClient::json(['servers' => [['id' => 7, 'name' => 'web-1', 'ip_address' => '192.0.2.10'], ['id' => 8, 'name' => 'web-2', 'ip_address' => null]]]),
            ScriptedHttpClient::json(['sites' => [['id' => 10, 'name' => 'www.example.test', 'aliases' => []]]]),
        );
        $client = $this->client($http);

        self::assertEquals(new ForgeServer(7, 'web-1', '192.0.2.10'), $client->server(7));
        self::assertEquals([new ForgeServer(7, 'web-1', '192.0.2.10'), new ForgeServer(8, 'web-2', null)], $client->servers());
        self::assertEquals([new ForgeSite(10, 7, 'www.example.test')], $client->sites(7));
        self::assertSame(['GET '.self::BASE.'/servers/7', 'GET '.self::BASE.'/servers', 'GET '.self::BASE.'/servers/7/sites'], $http->calls());
        self::assertSame('Bearer token', $http->header(0, 'Authorization'));
        self::assertSame('application/json', $http->header(0, 'Accept'));
    }

    public function testInstallsAnExistingCertificateOnTheSite(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['certificate' => ['id' => 3, 'domain' => 'www.example.test', 'request_status' => 'creating', 'existing' => true, 'active' => false]]));

        $certificate = $this->client($http)->certificates(1, 10, 'ignored.example.test')->installExisting('CHAIN', 'KEY');

        self::assertEquals(new ForgeCertificate(3, 'existing', 'creating', 'creating', false), $certificate);
        self::assertSame(['POST '.self::BASE.'/servers/1/sites/10/certificates'], $http->calls());
        self::assertSame(['type' => 'existing', 'key' => 'KEY', 'certificate' => 'CHAIN'], $http->body(0));
    }

    public function testReadsTheProgressFromRequestStatusWithoutAStatus(): void
    {
        $http = new ScriptedHttpClient(
            ScriptedHttpClient::json(['certificate' => ['id' => 3, 'request_status' => 'created', 'existing' => true, 'active' => true]]),
            ScriptedHttpClient::json(['certificate' => ['id' => 3, 'request_status' => 'failed', 'existing' => true, 'active' => false]]),
            ScriptedHttpClient::json(['certificate' => ['id' => 3, 'existing' => true]]),
        );
        $certificates = $this->client($http)->certificates(1, 10, 'www.example.test');

        $installed = $certificates->get(3);
        $failed = $certificates->get(3);
        $unknown = $certificates->get(3);

        self::assertTrue($installed->isInstalled());
        self::assertTrue($installed->active);
        self::assertTrue($failed->isFailed());
        self::assertSame('installing', $unknown->status, 'nothing said yet: keep waiting');
        self::assertSame(['GET '.self::BASE.'/servers/1/sites/10/certificates/3'], array_unique($http->calls()));
    }

    public function testUsesTheStatusWhenThereIsOne(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['certificates' => [
            ['id' => 1, 'domain' => 'www.example.test', 'type' => 'letsencrypt', 'request_status' => 'created', 'status' => 'installing', 'existing' => true, 'active' => false],
            ['id' => 2, 'domain' => 'www.example.test', 'request_status' => 'created', 'existing' => false, 'active' => true],
        ]]));

        self::assertEquals([
            new ForgeCertificate(1, 'letsencrypt', 'installing', 'created', false),
            new ForgeCertificate(2, 'new', 'installed', 'created', true),
        ], $this->client($http)->siteCertificates(1, 10));
        self::assertSame(['GET '.self::BASE.'/servers/1/sites/10/certificates'], $http->calls());
    }

    public function testActivatesAndDeletesCertificatesAcceptingEmptyResponses(): void
    {
        $http = new ScriptedHttpClient(
            new MockResponse('', ['http_code' => 200]),
            new MockResponse('', ['http_code' => 200]),
        );
        $certificates = $this->client($http)->certificates(1, 10, 'www.example.test');

        $certificates->activate(3);
        $certificates->delete(2);

        self::assertSame([
            'POST '.self::BASE.'/servers/1/sites/10/certificates/3/activate',
            'DELETE '.self::BASE.'/servers/1/sites/10/certificates/2',
        ], $http->calls());
    }

    public function testReportsTheApiErrorMessage(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['message' => 'Too many attempts.'], 429));

        try {
            $this->client($http)->servers();
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Forge GET /servers: HTTP 429: Too many attempts.', $e->getMessage());
            self::assertSame(429, $e->status);
        }
    }

    public function testRejectsAResponseWithoutItsWrapper(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => ['id' => 7]]));

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge GET /servers/7 failed: Forge server: "server" must be a map or list.');
        $this->client($http)->server(7);
    }

    private function client(ScriptedHttpClient $http): ForgeLegacyClient
    {
        return new ForgeLegacyClient($http->client(), 'token');
    }
}
