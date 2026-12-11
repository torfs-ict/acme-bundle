<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\Authorization;

final class AuthorizationTest extends TestCase
{
    public function testFindsAChallengeByType(): void
    {
        $authorization = Authorization::fromArray('https://acme.test/authz/1', [
            'status' => 'pending',
            'identifier' => ['type' => 'dns', 'value' => 'example.test'],
            'wildcard' => true,
            'challenges' => [
                ['type' => 'http-01', 'url' => 'https://acme.test/chall/1', 'token' => 't1', 'status' => 'pending'],
                ['type' => 'dns-01', 'url' => 'https://acme.test/chall/2', 'token' => 't2', 'status' => 'pending'],
            ],
        ]);

        self::assertTrue($authorization->wildcard);
        self::assertSame('https://acme.test/chall/2', $authorization->challenge('dns-01')?->url);
        self::assertNull($authorization->challenge('tls-alpn-01'));
    }
}
