<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Dns;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use TorfsIct\Acme\Dns\DohResolver;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class DohResolverTest extends TestCase
{
    public function testQueriesTheEndpointForDnsJson(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Status' => 0, 'Answer' => [['name' => 'example.test.', 'type' => 1, 'TTL' => 300, 'data' => '192.0.2.1']]]));

        self::assertSame(['192.0.2.1'], new DohResolver($http->client(), 'https://doh.test/dns-query')->query('example.test', 'A'));
        self::assertSame(['GET https://doh.test/dns-query?name=example.test&type=A'], $http->calls());
        self::assertSame('application/dns-json', $http->header(0, 'Accept'));
    }

    public function testUsesCloudflareByDefault(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Status' => 3]));

        self::assertSame([], new DohResolver($http->client())->query('missing.example.test', 'TXT'));
        self::assertSame(['GET https://cloudflare-dns.com/dns-query?name=missing.example.test&type=TXT'], $http->calls());
    }

    public function testKeepsOnlyTheTypeAskedForFromACnameChain(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Answer' => [
            ['name' => 'www.example.test.', 'type' => 5, 'data' => 'lb.example.test.'],
            ['name' => 'lb.example.test.', 'type' => 28, 'data' => '2001:db8::1'],
        ]]));

        self::assertSame(['2001:db8::1'], new DohResolver($http->client())->query('www.example.test', 'AAAA'));
    }

    public function testStripsTheTrailingDotOfNames(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Answer' => [['type' => 5, 'data' => 'lb.example.test.']]]));

        self::assertSame(['lb.example.test'], new DohResolver($http->client())->query('www.example.test', 'CNAME'));
    }

    public function testUnquotesAndJoinsTxtStrings(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Answer' => [
            ['type' => 16, 'data' => '"abc"'],
            ['type' => 16, 'data' => '"abc" "def"'],
            ['type' => 16, 'data' => '"say \"hi\""'],
            ['data' => 'unquoted'],
        ]]));

        self::assertSame(['abc', 'abcdef', 'say "hi"', 'unquoted'], new DohResolver($http->client())->query('_acme-challenge.example.test', 'TXT'));
    }

    public function testFiltersCaaRecords(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Answer' => [
            ['type' => 257, 'data' => '0 issue "sectigo.com"'],
            ['type' => 1, 'data' => '192.0.2.1'],
        ]]));

        self::assertSame(['0 issue "sectigo.com"'], new DohResolver($http->client())->query('example.test', 'CAA'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unsupportedTypes(): iterable
    {
        yield 'MX' => ['MX'];
        yield 'lowercase' => ['txt'];
    }

    #[DataProvider('unsupportedTypes')]
    public function testRejectsRecordTypesItCannotFilter(string $type): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['Answer' => [['type' => 15, 'data' => '10 mail.example.test.']]]));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('Unsupported record type %s.', $type));
        new DohResolver($http->client())->query('example.test', $type);
    }

    public function testFailsOnHttpErrors(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('', ['http_code' => 503]));

        try {
            new DohResolver($http->client())->query('example.test', 'A');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('DNS-over-HTTPS A example.test: HTTP 503', $e->getMessage());
            self::assertSame(503, $e->status);
        }
    }

    public function testWrapsTransportErrors(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('', ['error' => 'Connection timed out']));

        try {
            new DohResolver($http->client())->query('example.test', 'CNAME');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertStringStartsWith('DNS-over-HTTPS CNAME example.test failed: ', $e->getMessage());
            self::assertStringContainsString('Connection timed out', $e->getMessage());
            self::assertSame(0, $e->status);
            self::assertInstanceOf(TransportExceptionInterface::class, $e->getPrevious());
        }
    }

    public function testWrapsMalformedResponses(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('<html>Bad gateway</html>'));

        try {
            new DohResolver($http->client())->query('example.test', 'TXT');
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('DNS-over-HTTPS TXT example.test failed: DNS-over-HTTPS: invalid JSON (Syntax error).', $e->getMessage());
            self::assertInstanceOf(\UnexpectedValueException::class, $e->getPrevious());
        }
    }
}
