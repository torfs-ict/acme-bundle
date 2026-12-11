<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Dns;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Dns\DohResolver;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\Testing\ScriptedHttpClient;

final class PropagationWaiterTest extends TestCase
{
    private MockClock $clock;

    protected function setUp(): void
    {
        $this->clock = new MockClock('2026-01-01 00:00:00');
    }

    public function testWaitsUntilPublicDnsServesTheValue(): void
    {
        $dns = new ScriptedHttpClient(self::txt(), self::txt('stale'), self::txt('stale', 'token-value'));

        self::assertNull($this->waiter($dns)->waitFor('_acme-challenge.www.example.test', 'TXT', 'token-value', 300));

        self::assertCount(3, $dns->requests);
        self::assertSame('GET https://cloudflare-dns.com/dns-query?name=_acme-challenge.www.example.test&type=TXT', $dns->calls()[0]);
        self::assertSame('2026-01-01 00:00:10', $this->clock->now()->format('Y-m-d H:i:s'));
    }

    public function testGivesUpAfterTheTimeout(): void
    {
        $dns = new ScriptedHttpClient(self::txt(), self::txt(), self::txt());

        self::assertSame(
            'The TXT record _acme-challenge.www.example.test did not show up in public DNS within 10s.',
            $this->waiter($dns)->waitFor('_acme-challenge.www.example.test', 'TXT', 'token-value', 10),
        );
        self::assertSame('2026-01-01 00:00:10', $this->clock->now()->format('Y-m-d H:i:s'));
    }

    public function testRetriesAFailedLookupAndNamesItWhenItGivesUp(): void
    {
        $dns = new ScriptedHttpClient(new MockResponse('', ['http_code' => 503]), new MockResponse('', ['http_code' => 503]));

        self::assertSame(
            'The TXT record _acme-challenge.www.example.test did not show up in public DNS within 5s (last lookup failed: DNS-over-HTTPS TXT _acme-challenge.www.example.test: HTTP 503).',
            $this->waiter($dns)->waitFor('_acme-challenge.www.example.test', 'TXT', 'token-value', 5),
        );
    }

    public function testComparesHostNamesCaseInsensitivelyWithoutTheRootDot(): void
    {
        $dns = new ScriptedHttpClient(ScriptedHttpClient::json(['Status' => 0, 'Answer' => [['type' => 5, 'data' => 'ABC.CA.EXAMPLE.']]]));

        self::assertNull($this->waiter($dns)->waitFor('_validation.example.test', 'CNAME', 'abc.ca.example', 120, 10));
    }

    private function waiter(ScriptedHttpClient $dns): PropagationWaiter
    {
        return new PropagationWaiter(new DohResolver($dns->client()), $this->clock);
    }

    private static function txt(string ...$values): MockResponse
    {
        return ScriptedHttpClient::json(['Status' => 0, 'Answer' => array_map(static fn (string $v): array => ['type' => 16, 'data' => '"'.$v.'"'], $values)]);
    }
}
