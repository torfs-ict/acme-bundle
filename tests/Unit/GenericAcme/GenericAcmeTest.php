<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\GenericAcme;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\GenericAcme\GenericAcme;
use TorfsIct\Acme\Testing\FakeAcmeServer;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Util\ApiException;

final class GenericAcmeTest extends TestCase
{
    public function testUsesItsDirectoryAndEab(): void
    {
        $eab = new ExternalAccountBinding('kid', 'hmac');

        self::assertSame('https://ca.test/dir', new GenericAcme('https://ca.test/dir', $eab)->directoryUrl());
        self::assertSame($eab, new GenericAcme('https://ca.test/dir', $eab)->externalAccountBinding());
        self::assertNull(new GenericAcme('https://ca.test/dir')->externalAccountBinding());
    }

    public function testChecksTheDirectory(): void
    {
        $server = new FakeAcmeServer();

        self::assertSame('The directory answers; it requires External Account Binding.', new GenericAcme($server->directoryUrl())->check($server->client()));
    }

    public function testSaysWhenTheDirectoryDoesNotRequireEab(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['newNonce' => 'n', 'newAccount' => 'a', 'newOrder' => 'o']));

        self::assertSame('The directory answers.', new GenericAcme('https://ca.test/dir')->check($http->client()));
    }

    public function testListsTheProfilesTheDirectoryOffers(): void
    {
        $directory = ['newNonce' => 'n', 'newAccount' => 'a', 'newOrder' => 'o', 'meta' => ['profiles' => ['classic' => 'Classic', 'shortlived' => '6 days']]];
        $http = new ScriptedHttpClient(ScriptedHttpClient::json($directory));

        self::assertSame('The directory answers; profiles: classic, shortlived.', new GenericAcme('https://ca.test/dir')->check($http->client()));
    }

    public function testRefusesJsonThatIsNotAnAcmeDirectory(): void
    {
        $http = new ScriptedHttpClient(ScriptedHttpClient::json(['status' => 'ok', 'newNonce' => 'n']));

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('https://ca.test/dir is not an ACME directory: it lists no newAccount, newOrder.');
        new GenericAcme('https://ca.test/dir')->check($http->client());
    }

    public function testReportsAnUnreachableDirectory(): void
    {
        $http = new ScriptedHttpClient(new MockResponse('', ['error' => 'Could not resolve host']));

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Could not load the ACME directory https://ca.test/dir');
        new GenericAcme('https://ca.test/dir')->check($http->client());
    }
}
