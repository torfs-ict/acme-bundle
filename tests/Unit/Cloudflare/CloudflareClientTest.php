<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Cloudflare;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use TorfsIct\Acme\Cloudflare\CloudflareClient;
use TorfsIct\Acme\Cloudflare\CloudflareDnsRecord;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class CloudflareClientTest extends TestCase
{
    private const string BASE = 'https://api.cloudflare.com/client/v4';

    public function testLooksUpAZoneOnceWithBearerAuth(): void
    {
        $http = new ScriptedHttpClient(self::ok([['id' => 'zone-1', 'name' => 'example.test']]));
        $client = new CloudflareClient($http->client(), 'cf-token');

        self::assertSame('zone-1', $client->zoneId('example.test'));
        self::assertSame('zone-1', $client->zoneId('example.test'));
        self::assertSame(['example.test', 'zone-1'], $client->zoneFor('example.test'));
        self::assertSame(['GET '.self::BASE.'/zones?name=example.test'], $http->calls());
        self::assertSame('Bearer cf-token', $http->header(0, 'Authorization'));
    }

    public function testRefusesAZoneTheTokenCannotSee(): void
    {
        $client = new CloudflareClient(new ScriptedHttpClient(self::ok([]))->client(), 'cf-token');

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Cloudflare zone example.test not found (or the token has no access to it).');
        $client->zoneId('example.test');
    }

    public function testFindsTheZoneOfAHostByItsLongestSuffix(): void
    {
        $http = new ScriptedHttpClient(self::ok([]), self::ok([['id' => 'zone-1']]));

        self::assertSame(['example.test', 'zone-1'], new CloudflareClient($http->client(), 't')->zoneFor('_acme-challenge.Example.Test.'));
        self::assertSame([
            'GET '.self::BASE.'/zones?name=_acme-challenge.example.test',
            'GET '.self::BASE.'/zones?name=example.test',
        ], $http->calls());
    }

    public function testFindsNoZoneWhenNoSuffixOfAHostIsAZone(): void
    {
        $http = new ScriptedHttpClient(self::ok([]), self::ok([]));
        $client = new CloudflareClient($http->client(), 't');

        self::assertNull($client->zoneFor('www.example.test'));
        self::assertSame([
            'GET '.self::BASE.'/zones?name=www.example.test',
            'GET '.self::BASE.'/zones?name=example.test',
        ], $http->calls(), 'the bare TLD is never looked up');
    }

    public function testListsDnsRecords(): void
    {
        $http = new ScriptedHttpClient(self::ok([
            ['id' => 'rec-1', 'type' => 'TXT', 'name' => '_acme-challenge.example.test', 'content' => '"abc"'],
            ['id' => 'rec-2', 'type' => 'TXT', 'name' => '_acme-challenge.example.test', 'content' => '"def"', 'proxied' => false],
        ]));

        $records = new CloudflareClient($http->client(), 't')->dnsRecords('zone-1', 'TXT', '_acme-challenge.example.test');

        self::assertEquals([
            new CloudflareDnsRecord('rec-1', 'TXT', '_acme-challenge.example.test', '"abc"', false),
            new CloudflareDnsRecord('rec-2', 'TXT', '_acme-challenge.example.test', '"def"', false),
        ], $records);
        self::assertSame(['GET '.self::BASE.'/zones/zone-1/dns_records?type=TXT&name=_acme-challenge.example.test&per_page=100'], $http->calls());
    }

    public function testCreatesTxtRecordsQuotedAndUpdatesOthersVerbatim(): void
    {
        $http = new ScriptedHttpClient(
            self::ok(['id' => 'rec-1', 'type' => 'TXT', 'name' => '_acme-challenge.example.test', 'content' => '"abc"', 'proxied' => false]),
            self::ok(['id' => 'rec-2', 'type' => 'CNAME', 'name' => 'www.example.test', 'content' => 'lb.example.test', 'proxied' => true]),
        );
        $client = new CloudflareClient($http->client(), 't');

        self::assertEquals(new CloudflareDnsRecord('rec-1', 'TXT', '_acme-challenge.example.test', '"abc"', false), $client->createDnsRecord('zone-1', 'TXT', '_acme-challenge.example.test', 'abc'));
        self::assertEquals(new CloudflareDnsRecord('rec-2', 'CNAME', 'www.example.test', 'lb.example.test', true), $client->updateDnsRecord('zone-1', 'rec-2', 'CNAME', 'www.example.test', 'lb.example.test', 300));

        self::assertSame([
            'POST '.self::BASE.'/zones/zone-1/dns_records',
            'PUT '.self::BASE.'/zones/zone-1/dns_records/rec-2',
        ], $http->calls());
        self::assertSame(['type' => 'TXT', 'name' => '_acme-challenge.example.test', 'content' => '"abc"', 'ttl' => 60, 'proxied' => false], $http->body(0));
        self::assertSame(['type' => 'CNAME', 'name' => 'www.example.test', 'content' => 'lb.example.test', 'ttl' => 300, 'proxied' => false], $http->body(1));
    }

    public function testDoesNotDoubleQuoteTxtContent(): void
    {
        $http = new ScriptedHttpClient(self::ok(['id' => 'rec-1', 'type' => 'TXT', 'name' => 'n', 'content' => '"abc"']));

        new CloudflareClient($http->client(), 't')->createDnsRecord('zone-1', 'TXT', 'n', '"abc"');

        self::assertSame('"abc"', $http->body(0)['content']);
    }

    public function testListsEveryZoneSorted(): void
    {
        $firstPage = array_map(static fn (int $i): array => ['id' => 'z'.$i, 'name' => \sprintf('zone%02d.test', 50 - $i)], range(1, 50));
        $http = new ScriptedHttpClient(self::ok($firstPage), self::ok([['id' => 'z51', 'name' => 'a-last-page.test']]));

        $zones = new CloudflareClient($http->client(), 't')->zones();

        self::assertCount(51, $zones);
        self::assertSame('a-last-page.test', $zones[0]);
        self::assertSame([
            'GET '.self::BASE.'/zones?per_page=50&page=1',
            'GET '.self::BASE.'/zones?per_page=50&page=2',
        ], $http->calls());
    }

    public function testDeletesDnsRecords(): void
    {
        $http = new ScriptedHttpClient(self::ok(['id' => 'rec-1']));

        new CloudflareClient($http->client(), 't')->deleteDnsRecord('zone-1', 'rec-1');

        self::assertSame(['DELETE '.self::BASE.'/zones/zone-1/dns_records/rec-1'], $http->calls());
    }

    public function testReportsEveryApiError(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json([
            'success' => false,
            'errors' => [['code' => 1414, 'message' => 'Invalid DNS record content.'], ['code' => 9109]],
            'result' => null,
        ], 400));

        try {
            new CloudflareClient($http->client(), 't')->createDnsRecord('zone-1', 'TXT', 'n', 'v');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Cloudflare POST /zones/zone-1/dns_records: HTTP 400: Invalid DNS record content.; {"code":9109}', $e->getMessage());
            self::assertSame(400, $e->status);
        }
    }

    public function testTreatsAnUnsuccessfulOkResponseAsAnError(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['result' => []]));

        try {
            new CloudflareClient($http->client(), 't')->dnsRecords('zone-1', 'TXT', 'n');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Cloudflare GET /zones/zone-1/dns_records: HTTP 200: unknown error', $e->getMessage());
            self::assertSame(200, $e->status);
        }
    }

    public function testWrapsTransportErrors(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('', ['error' => 'Connection timed out']));

        try {
            new CloudflareClient($http->client(), 't')->deleteDnsRecord('zone-1', 'rec-1');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertStringStartsWith('Cloudflare DELETE /zones/zone-1/dns_records/rec-1 failed: ', $e->getMessage());
            self::assertSame(0, $e->status);
            self::assertInstanceOf(TransportExceptionInterface::class, $e->getPrevious());
        }
    }

    public function testWrapsResponsesThatAreNotJson(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('<html>Bad gateway</html>', ['http_code' => 502]));

        try {
            new CloudflareClient($http->client(), 't')->zoneId('example.test');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertStringStartsWith('Cloudflare GET /zones failed: Cloudflare /zones: invalid JSON', $e->getMessage());
            self::assertInstanceOf(\UnexpectedValueException::class, $e->getPrevious());
        }
    }

    public function testRejectsAResultOfTheWrongShape(): void
    {
        $http = new ScriptedHttpClient(self::ok('rec-1'));

        try {
            new CloudflareClient($http->client(), 't')->createDnsRecord('zone-1', 'TXT', 'n', 'v');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Cloudflare POST /zones/zone-1/dns_records failed: Cloudflare: "result" must be a map or list.', $e->getMessage());
            self::assertSame(0, $e->status);
            self::assertInstanceOf(\UnexpectedValueException::class, $e->getPrevious());
        }
    }

    private static function ok(mixed $result): MockResponse
    {
        return ScriptedHttpClient::json(['success' => true, 'errors' => [], 'messages' => [], 'result' => $result]);
    }
}
