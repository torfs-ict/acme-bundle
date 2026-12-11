<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\LaravelForge;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use TorfsIct\Acme\LaravelForge\ForgeCertificate;
use TorfsIct\Acme\LaravelForge\ForgeDomain;
use TorfsIct\Acme\LaravelForge\ForgeOrganizationClient;
use TorfsIct\Acme\LaravelForge\ForgeServer;
use TorfsIct\Acme\LaravelForge\ForgeSite;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class ForgeOrganizationClientTest extends TestCase
{
    private const string BASE = 'https://forge.laravel.com/api/orgs/acme';

    public function testReadsAServerWithBearerAuthUnderTheEncodedOrganization(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => ['id' => 7, 'attributes' => ['name' => 'web-1', 'ip_address' => '192.0.2.10']]]));

        $server = new ForgeOrganizationClient($http->client(), 'secret-token', 'acme corp')->server(7);

        self::assertEquals(new ForgeServer(7, 'web-1', '192.0.2.10'), $server);
        self::assertSame('GET', $http->requests[0]['method']);
        self::assertSame('https://forge.laravel.com/api/orgs/acme%20corp/servers/7', $http->requests[0]['url']);
        self::assertSame('Bearer secret-token', $http->header(0, 'Authorization'));
        self::assertSame('application/json', $http->header(0, 'Accept'));
        self::assertSame('', $http->requests[0]['body']);
    }

    public function testFollowsTheCursorAcrossPages(): void
    {
        $http = new ScriptedHttpClient(
            ScriptedHttpClient::json(['data' => [['id' => 1, 'attributes' => ['name' => 'web-1', 'ip_address' => '192.0.2.10']]], 'meta' => ['next_cursor' => 'abc']]),
            ScriptedHttpClient::json(['data' => [['id' => 2, 'attributes' => ['name' => 'web-2']]], 'meta' => ['next_cursor' => null]]),
        );

        $servers = $this->client($http)->servers();

        self::assertEquals([new ForgeServer(1, 'web-1', '192.0.2.10'), new ForgeServer(2, 'web-2', null)], $servers);
        self::assertSame([
            'GET '.self::BASE.'/servers?page[size]=100',
            'GET '.self::BASE.'/servers?page[size]=100&page[cursor]=abc',
        ], $http->calls());
    }

    public function testListsAServersSites(): void
    {
        // Like the real API: string ids, and no server relationship unless it's included.
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => [
            ['id' => '10', 'type' => 'sites', 'attributes' => ['name' => 'www.example.test']],
            ['id' => '11', 'type' => 'sites', 'attributes' => ['name' => 'staging.example.test']],
        ]]));

        self::assertEquals([
            new ForgeSite(10, 1, 'www.example.test'),
            new ForgeSite(11, 1, 'staging.example.test'),
        ], $this->client($http)->sites(1));
        self::assertSame(['GET '.self::BASE.'/servers/1/sites?page[size]=100'], $http->calls());
    }

    public function testListsASitesDomains(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => [
            ['id' => 100, 'attributes' => ['name' => 'www.example.test', 'type' => 'primary', 'status' => 'enabled']],
        ]]));

        self::assertEquals([new ForgeDomain(100, 'www.example.test', 'primary', 'enabled')], $this->client($http)->domains(1, 10));
        self::assertSame(['GET '.self::BASE.'/servers/1/sites/10/domains?page[size]=100'], $http->calls());
    }

    public function testListsAndReadsCertificates(): void
    {
        $http = new ScriptedHttpClient(
            ScriptedHttpClient::json(['data' => [
                ['id' => 1000, 'attributes' => ['type' => 'existing', 'status' => 'installed', 'request_status' => 'created', 'active' => true]],
                ['id' => 1001, 'attributes' => ['type' => 'letsencrypt', 'status' => 'installing']],
            ]]),
            ScriptedHttpClient::json(['data' => ['id' => 1001, 'attributes' => ['type' => 'letsencrypt', 'status' => 'failed', 'request_status' => null, 'active' => false]]]),
        );
        $client = $this->client($http);

        self::assertEquals([
            new ForgeCertificate(1000, 'existing', 'installed', 'created', true),
            new ForgeCertificate(1001, 'letsencrypt', 'installing', null, false),
        ], $client->domainCertificates(1, 10, 100));
        self::assertEquals(new ForgeCertificate(1001, 'letsencrypt', 'failed', null, false), $client->certificate(1, 10, 100, 1001));
        self::assertSame([
            'GET '.self::BASE.'/servers/1/sites/10/domains/100/certificates?page[size]=100',
            'GET '.self::BASE.'/servers/1/sites/10/domains/100/certificates/1001',
        ], $http->calls());
    }

    public function testFindsTheCertificatesOfADomainRecordByName(): void
    {
        $http = new ScriptedHttpClient(
            ScriptedHttpClient::json(['data' => [
                ['id' => 99, 'attributes' => ['name' => 'other.example.test', 'type' => 'alias', 'status' => 'enabled']],
                ['id' => 100, 'attributes' => ['name' => 'www.example.test', 'type' => 'primary', 'status' => 'enabled']],
            ]]),
            ScriptedHttpClient::json(['data' => ['id' => 1000, 'attributes' => ['type' => 'existing', 'status' => 'installed', 'active' => true]]]),
            new MockResponse('', ['http_code' => 202]),
            new MockResponse('', ['http_code' => 204]),
        );

        $certificates = $this->client($http)->certificates(1, 10, 'WWW.Example.Test');
        $certificates->get(1000);
        $certificates->activate(1000);
        $certificates->delete(1000);

        self::assertSame([
            'GET '.self::BASE.'/servers/1/sites/10/domains?page[size]=100',
            'GET '.self::BASE.'/servers/1/sites/10/domains/100/certificates/1000',
            'POST '.self::BASE.'/servers/1/sites/10/domains/100/certificates/1000/actions',
            'DELETE '.self::BASE.'/servers/1/sites/10/domains/100/certificates/1000',
        ], $http->calls());
    }

    public function testRefusesASiteWithoutTheDomain(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => [
            ['id' => 100, 'attributes' => ['name' => 'www.example.test', 'type' => 'primary', 'status' => 'enabled']],
        ]]));

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge site 10 on server 1 has no domain idp.example.test; set the install target\'s domain to one of its domains.');
        $this->client($http)->certificates(1, 10, 'idp.example.test');
    }

    public function testInstallsAnExistingCertificate(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => ['id' => 1002, 'attributes' => ['type' => 'existing', 'status' => 'installing', 'request_status' => 'creating']]], 201));

        $certificate = $this->client($http)->installExistingCertificate(1, 10, 100, 'CHAIN', 'KEY', true);

        self::assertEquals(new ForgeCertificate(1002, 'existing', 'installing', 'creating', false), $certificate);
        self::assertSame(['POST '.self::BASE.'/servers/1/sites/10/domains/100/certificates'], $http->calls());
        self::assertSame(['type' => 'existing', 'enable' => true, 'existing' => ['certificate' => 'CHAIN', 'key' => 'KEY']], $http->body(0));
        self::assertSame('application/json', $http->header(0, 'Content-Type'));
    }

    public function testEnablesAndDeletesCertificatesAcceptingEmptyResponses(): void
    {
        $http = new ScriptedHttpClient(
            new MockResponse('', ['http_code' => 202]),
            new MockResponse(" \n", ['http_code' => 204]),
        );
        $client = $this->client($http);

        $client->enableCertificate(1, 10, 100, 1002);
        $client->deleteCertificate(1, 10, 100, 1000);

        self::assertSame([
            'POST '.self::BASE.'/servers/1/sites/10/domains/100/certificates/1002/actions',
            'DELETE '.self::BASE.'/servers/1/sites/10/domains/100/certificates/1000',
        ], $http->calls());
        self::assertSame(['action' => 'enable'], $http->body(0));
    }

    public function testReportsTheApiErrorMessage(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['message' => 'This action is unauthorized.'], 403));

        try {
            $this->client($http)->server(1);
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Forge GET /servers/1: HTTP 403: This action is unauthorized.', $e->getMessage());
            self::assertSame(403, $e->status);
        }
    }

    public function testReportsTheStartOfANonJsonErrorBody(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('<html>'.str_repeat('x', 400), ['http_code' => 502]));

        try {
            $this->client($http)->deleteCertificate(1, 10, 100, 1000);
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Forge DELETE /servers/1/sites/10/domains/100/certificates/1000: HTTP 502: <html>'.str_repeat('x', 294), $e->getMessage());
            self::assertSame(502, $e->status);
        }
    }

    public function testWrapsTransportErrors(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('', ['error' => 'Could not resolve host']));

        try {
            $this->client($http)->servers();
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertStringStartsWith('Forge GET /servers failed: ', $e->getMessage());
            self::assertStringContainsString('Could not resolve host', $e->getMessage());
            self::assertSame(0, $e->status);
            self::assertInstanceOf(TransportExceptionInterface::class, $e->getPrevious());
        }
    }

    public function testRejectsMalformedPayloads(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['data' => ['id' => 'seven', 'attributes' => ['name' => 'web-1']]]));

        try {
            $this->client($http)->server(7);
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Forge GET /servers/7 failed: Forge server: "id" must be an integer.', $e->getMessage());
            self::assertSame(0, $e->status);
            self::assertInstanceOf(\UnexpectedValueException::class, $e->getPrevious());
        }
    }

    public function testRejectsANonJsonSuccessBody(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('<html>Maintenance</html>'));

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge GET /servers failed: Forge /servers: invalid JSON (Syntax error).');
        $this->client($http)->servers();
    }

    private function client(ScriptedHttpClient $http): ForgeOrganizationClient
    {
        return new ForgeOrganizationClient($http->client(), 'token', 'acme');
    }
}
