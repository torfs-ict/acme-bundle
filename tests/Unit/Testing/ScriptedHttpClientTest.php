<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Testing;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Testing\ScriptedHttpClient;

final class ScriptedHttpClientTest extends TestCase
{
    public function testRecordsWhatWasSent(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['ok' => true]));

        $response = $http->client()->request('POST', 'https://api.test/things?q=a%20b', ['json' => ['name' => 'x'], 'headers' => ['X-Token' => 'secret']]);

        self::assertSame(['ok' => true], $response->toArray());
        self::assertSame(['POST https://api.test/things?q=a b'], $http->calls());
        self::assertSame(['name' => 'x'], $http->body(0));
        self::assertSame('secret', $http->header(0, 'X-Token'));
        self::assertNull($http->header(0, 'X-Missing'));
    }

    public function testRefusesARequestNothingWasScriptedFor(): void
    {
        $http = new ScriptedHttpClient();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Unexpected request GET https://api.test/.');
        $http->client()->request('GET', 'https://api.test/')->getContent();
    }
}
