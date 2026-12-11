<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\LetsEncrypt;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\LetsEncrypt\LetsEncrypt;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class LetsEncryptTest extends TestCase
{
    private const array DIRECTORY = ['newNonce' => 'n', 'newAccount' => 'a', 'newOrder' => 'o'];

    public function testUsesTheEnvironmentsDirectoryWithoutEab(): void
    {
        self::assertSame('https://acme-v02.api.letsencrypt.org/directory', LetsEncrypt::production()->directoryUrl());
        self::assertFalse(LetsEncrypt::production()->isStaging());
        self::assertSame('https://acme-staging-v02.api.letsencrypt.org/directory', LetsEncrypt::staging()->directoryUrl());
        self::assertTrue(LetsEncrypt::staging()->isStaging());
        self::assertNull(LetsEncrypt::production()->externalAccountBinding());
    }

    public function testChecksTheDirectoryAndListsTheProfiles(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(self::DIRECTORY + ['meta' => ['profiles' => ['tlsserver' => 'TLS server', 'classic' => 'Classic', 'shortlived' => '6 days']]]));

        self::assertSame('The staging directory answers; profiles: classic, shortlived, tlsserver.', LetsEncrypt::staging()->check($http->client()));
        self::assertSame(['GET https://acme-staging-v02.api.letsencrypt.org/directory'], $http->calls());
    }

    public function testChecksADirectoryThatListsNoProfiles(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(self::DIRECTORY));

        self::assertSame('The production directory answers.', LetsEncrypt::production()->check($http->client()));
    }

    public function testReportsAnUnreachableDirectory(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('', ['error' => 'Could not resolve host']));

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Could not load the ACME directory https://acme-v02.api.letsencrypt.org/directory');
        LetsEncrypt::production()->check($http->client());
    }
}
