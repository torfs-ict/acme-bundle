<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Dns;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Dns\CaaCheck;
use TorfsIct\Acme\Dns\DohResolver;
use TorfsIct\Acme\Util\ApiException;

final class CaaCheckTest extends TestCase
{
    /** @var list<string> names looked up, in order */
    private array $queried = [];

    public function testClimbsToTheClosestRecordSet(): void
    {
        $caa = $this->check(['example.test' => ['0 issue "sectigo.com"']]);

        self::assertSame(
            'CAA records at example.test don\'t let letsencrypt.org issue for www.sub.example.test: 0 issue "sectigo.com"',
            $caa->problem(['www.sub.example.test'], ['letsencrypt.org']),
        );
        self::assertSame(['www.sub.example.test', 'sub.example.test', 'example.test'], $this->queried);
        self::assertNull($caa->problem(['www.sub.example.test'], ['sectigo.com']));
    }

    public function testAllowsWhatHasNoIssueRecordsAtAll(): void
    {
        $caa = $this->check(['example.test' => ['0 iodef "mailto:security@example.test"']]);

        self::assertNull($caa->problem(['www.example.test', 'other.test'], ['letsencrypt.org']));
        self::assertNull($caa->problem(['www.example.test'], []), 'no identities: nothing to compare');
    }

    public function testMatchesTheIssuerDomainWithoutItsParameters(): void
    {
        $caa = $this->check(['example.test' => ['0 issue "LetsEncrypt.org; validationmethods=dns-01"', '0 issue "pki.goog"']]);

        self::assertNull($caa->problem(['example.test'], ['letsencrypt.org']));
    }

    public function testAnEmptyIssueValueAllowsNoCa(): void
    {
        $caa = $this->check(['example.test' => ['0 issue ";"']]);

        self::assertNotNull($caa->problem(['example.test'], ['letsencrypt.org']));
    }

    public function testWildcardsFollowIssuewildWhenThereIsOne(): void
    {
        $caa = $this->check(['example.test' => ['0 issue "letsencrypt.org"', '0 issuewild "sectigo.com"']]);

        self::assertNull($caa->problem(['example.test'], ['letsencrypt.org']));
        self::assertStringContainsString('for *.example.test', (string) $caa->problem(['example.test', '*.example.test'], ['letsencrypt.org']));

        $issueOnly = $this->check(['example.test' => ['0 issue "letsencrypt.org"']]);
        self::assertNull($issueOnly->problem(['*.example.test'], ['letsencrypt.org']));
    }

    public function testAnUnknownCriticalPropertyForbidsIssuance(): void
    {
        self::assertNotNull($this->check(['example.test' => ['0 issue "letsencrypt.org"', '128 future "x"']])->problem(['example.test'], ['letsencrypt.org']));
        self::assertNull($this->check(['example.test' => ['0 issue "letsencrypt.org"', '0 future "x"']])->problem(['example.test'], ['letsencrypt.org']));
    }

    public function testReadsTheGenericRecordFormat(): void
    {
        // 0 issue "sectigo.com", as RFC 3597 \# <length> <hex>.
        $hex = bin2hex("\x00\x05issuesectigo.com");
        $caa = $this->check(['example.test' => [\sprintf('\# %d %s', \strlen($hex) / 2, chunk_split($hex, 2, ' '))]]);

        self::assertNotNull($caa->problem(['example.test'], ['letsencrypt.org']));
        self::assertNull($caa->problem(['example.test'], ['sectigo.com']));
    }

    public function testIgnoresRecordsItCannotRead(): void
    {
        $caa = $this->check(['example.test' => ['\\# 1 00', 'garbage', '0 issue "letsencrypt.org"']]);

        self::assertNull($caa->problem(['example.test'], ['letsencrypt.org']));
        self::assertNotNull($caa->problem(['example.test'], ['sectigo.com']));
    }

    public function testAFailingLookupIsAnApiException(): void
    {
        $caa = new CaaCheck(new DohResolver(new MockHttpClient(new MockResponse('', ['http_code' => 503]))));

        $this->expectException(ApiException::class);
        $caa->problem(['example.test'], ['letsencrypt.org']);
    }

    /**
     * @param array<string, list<string>> $records CAA data per name
     */
    private function check(array $records): CaaCheck
    {
        $this->queried = [];
        $http = new MockHttpClient(function (string $method, string $url) use ($records): MockResponse {
            parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
            $name = \is_string($query['name'] ?? null) ? $query['name'] : '';
            $this->queried[] = $name;
            $answers = array_map(static fn (string $data): array => ['name' => $name, 'type' => 257, 'data' => $data], $records[$name] ?? []);

            return new MockResponse(json_encode(['Status' => 0, 'Answer' => $answers], \JSON_THROW_ON_ERROR));
        });

        return new CaaCheck(new DohResolver($http));
    }
}
