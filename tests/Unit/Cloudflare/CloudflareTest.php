<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Cloudflare;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\ChallengeProvider\DnsRecord;
use TorfsIct\Acme\Cloudflare\Cloudflare;
use TorfsIct\Acme\Testing\FakeCloudflareApi;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class CloudflareTest extends TestCase
{
    private FakeCloudflareApi $api;
    private Cloudflare $cloudflare;

    protected function setUp(): void
    {
        $this->api = new FakeCloudflareApi(['example.test', 'other.test']);
        $this->cloudflare = new Cloudflare($this->api);
    }

    public function testChecksTheTokenByListingZones(): void
    {
        self::assertSame('2 zones: example.test, other.test', $this->cloudflare->check());
        self::assertSame('1 zone: example.test', new Cloudflare(new FakeCloudflareApi(['example.test']))->check());
        self::assertSame('The token works, but it can\'t see any zone.', new Cloudflare(new FakeCloudflareApi([]))->check());
    }

    public function testBuildsTheRealClientFromAToken(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['success' => true, 'result' => [], 'result_info' => ['total_pages' => 1]]));

        self::assertSame('The token works, but it can\'t see any zone.', Cloudflare::withToken($http->client(), 'cf-token')->check());
        self::assertSame('Bearer cf-token', $http->header(0, 'Authorization'));
    }

    public function testSupportsDomainsInItsZones(): void
    {
        self::assertTrue($this->cloudflare->supports('www.example.test'));
        self::assertTrue($this->cloudflare->supports('*.example.test'));
        self::assertFalse($this->cloudflare->supports('www.elsewhere.test'));
    }

    public function testPublishesAndRemovesTheChallengeRecord(): void
    {
        $handle = $this->cloudflare->presentDns01('*.example.test', 'token-value');
        $this->cloudflare->cleanupDns01('*.example.test', $handle);

        self::assertSame('zone-example.test/rec-1', $handle);
        self::assertSame(['create TXT _acme-challenge.example.test token-value', 'delete rec-1'], $this->api->calls);
    }

    public function testReportsACleanupThatFails(): void
    {
        $handle = $this->cloudflare->presentDns01('www.example.test', 'token-value');
        $this->api->deleteFailure = new ApiException('Cloudflare: HTTP 500', 500);

        try {
            $this->cloudflare->cleanupDns01('www.example.test', $handle);
            self::fail('the failure should surface');
        } catch (ApiException $e) {
            self::assertSame(500, $e->status);
        }
        self::assertCount(1, $this->api->records, 'the record is still there');
    }

    public function testRefusesAChallengeOutsideItsZones(): void
    {
        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('No Cloudflare zone found for _acme-challenge.www.elsewhere.test (or the token has no access to it).');

        $this->cloudflare->presentDns01('www.elsewhere.test', 'v');
    }

    public function testManagesSetUpRecords(): void
    {
        self::assertSame('example.test', $this->cloudflare->zoneFor('*.www.example.test'));
        self::assertNull($this->cloudflare->zoneFor('elsewhere.test'));

        $created = $this->cloudflare->putRecord('example.test', 'CNAME', '_validation.example.test', 'abc.ca.example', 3600);
        self::assertEquals(new DnsRecord('rec-1', 'CNAME', '_validation.example.test', 'abc.ca.example'), $created);
        self::assertEquals([$created], $this->cloudflare->records('example.test', 'CNAME', '_validation.example.test'));

        $updated = $this->cloudflare->putRecord('example.test', 'CNAME', '_validation.example.test', 'def.ca.example', 3600, $created);
        self::assertSame('def.ca.example', $updated->value);
        self::assertSame(['create CNAME _validation.example.test abc.ca.example', 'update CNAME _validation.example.test def.ca.example'], $this->api->calls);
    }
}
