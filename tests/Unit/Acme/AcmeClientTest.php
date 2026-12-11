<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Acme\AcmeException;
use TorfsIct\Acme\Acme\Challenge;
use TorfsIct\Acme\Testing\FakeAcmeServer;
use TorfsIct\Acme\Testing\ScriptedHttpClient;
use TorfsIct\Acme\Tests\Support\Base64UrlSecret;

final class AcmeClientTest extends TestCase
{
    public function testRefusesToRegisterWithoutEabWhenTheCaRequiresIt(): void
    {
        $server = new FakeAcmeServer();
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('External Account Binding');
        $client->registerAccount('ops@example.test');
    }

    public function testRegistersWithEab(): void
    {
        $server = new FakeAcmeServer();
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        self::assertSame(FakeAcmeServer::BASE.'/account/1', $client->registerAccount('ops@example.test', 'kid-1', Base64UrlSecret::VALUE));
    }

    public function testReadsRenewalInfoWhenTheDirectoryAdvertisesIt(): void
    {
        $server = new FakeAcmeServer();
        $server->knownCertIds[] = 'aki.serial';
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        self::assertNull($client->renewalInfo('other.serial'), 'a certificate the CA did not issue');
        $info = $client->renewalInfo('aki.serial');
        self::assertNotNull($info);
        self::assertSame('2030-01-01', $info->start->format('Y-m-d'));
        self::assertContains('GET /renewal-info/aki.serial', $server->requests);
    }

    public function testHasNoRenewalInfoWithoutAri(): void
    {
        $server = new FakeAcmeServer();
        $server->ari = false;
        $server->knownCertIds[] = 'aki.serial';
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        self::assertNull($client->renewalInfo('aki.serial'));
    }

    public function testAFailingRenewalInfoRequestIsAnAcmeException(): void
    {
        $server = new FakeAcmeServer();
        $server->queue('/renewal-info/aki.serial', new MockResponse('oops', ['http_code' => 500]));
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('ARI renewalInfo request failed');
        $client->renewalInfo('aki.serial');
    }

    public function testAnUnreachableDirectoryIsAnAcmeException(): void
    {
        $server = new FakeAcmeServer();
        $server->queue('/directory', new MockResponse('', ['http_code' => 503]));
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('Could not load the ACME directory https://acme.test/directory');
        $client->externalAccountRequired();
    }

    public function testRegistersWithoutEabWhenTheCaDoesNotRequireIt(): void
    {
        $server = new FakeAcmeServer();
        $server->externalAccountRequired = false;
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        self::assertSame(FakeAcmeServer::BASE.'/account/1', $client->registerAccount('ops@example.test'));
    }

    public function testAFailingNonceRequestIsAnAcmeException(): void
    {
        $server = new FakeAcmeServer();
        $server->queue('/nonce', new MockResponse('', ['error' => 'connection reset']));
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('Could not get an ACME nonce: connection reset');
        $client->registerAccount('ops@example.test', 'kid-1', Base64UrlSecret::VALUE);
    }

    public function testANonceResponseWithoutReplayNonceIsAnAcmeException(): void
    {
        $server = new FakeAcmeServer();
        $server->queue('/nonce', new MockResponse(''));
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('no Replay-Nonce');
        $client->registerAccount('ops@example.test', 'kid-1', Base64UrlSecret::VALUE);
    }

    public function testANewAccountWithoutLocationIsAnAcmeException(): void
    {
        $server = new FakeAcmeServer();
        $server->queue('/new-account', new MockResponse('{"status":"valid"}', ['http_code' => 201]));
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('The ACME newAccount response has no Location header.');
        $client->registerAccount('ops@example.test', 'kid-1', Base64UrlSecret::VALUE);
    }

    public function testSignedRequestsNeedAnAccount(): void
    {
        $server = new FakeAcmeServer();
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('No ACME account');
        $client->newOrder(['www.example.test']);
    }

    public function testRetriesABadNonceUpToThreeTimes(): void
    {
        $server = new FakeAcmeServer();
        $client = $this->registeredClient($server);
        for ($i = 0; $i < 3; ++$i) {
            $server->queueProblem('/new-order', 'badNonce');
        }

        $order = $client->newOrder(['www.example.test']);

        self::assertSame(FakeAcmeServer::BASE.'/order/1', $order->url);
        self::assertCount(4, array_filter($server->requests, static fn (string $r): bool => 'POST /new-order' === $r));
    }

    public function testGivesUpAfterAFourthBadNonce(): void
    {
        $server = new FakeAcmeServer();
        $client = $this->registeredClient($server);
        for ($i = 0; $i < 4; ++$i) {
            $server->queueProblem('/new-order', 'badNonce');
        }

        try {
            $client->newOrder(['www.example.test']);
            self::fail('Expected the fourth badNonce to be thrown.');
        } catch (AcmeException $e) {
            self::assertTrue($e->isType('badNonce'));
            self::assertSame(400, $e->status);
            self::assertSame('ACME request to https://acme.test/new-order: queued badNonce (urn:ietf:params:acme:error:badNonce, HTTP 400)', $e->getMessage());
        }
        self::assertCount(4, array_filter($server->requests, static fn (string $r): bool => 'POST /new-order' === $r));
    }

    public function testAProblemWithoutAJsonBodyIsStillReported(): void
    {
        $server = new FakeAcmeServer();
        $client = $this->registeredClient($server);
        $server->queue('/new-order', new MockResponse('<html>Bad Gateway</html>', ['http_code' => 502]));

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('no detail given (unknown problem, HTTP 502)');
        $client->newOrder(['www.example.test']);
    }

    public function testATransportErrorIsAnAcmeException(): void
    {
        $server = new FakeAcmeServer();
        $client = $this->registeredClient($server);
        $server->queue('/new-order', new MockResponse('', ['error' => 'connection reset']));

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('ACME request to https://acme.test/new-order failed: connection reset');
        $client->newOrder(['www.example.test']);
    }

    public function testReadsRetryAfterAsSecondsOrAnHttpDate(): void
    {
        $server = new FakeAcmeServer();
        $client = $this->registeredClient($server);
        $url = $client->newOrder(['www.example.test'])->url;

        self::assertNull($client->order($url)->retryAfter);

        $server->retryAfter = '7';
        self::assertSame(7, $client->order($url)->retryAfter);

        $server->retryAfter = gmdate('D, d M Y H:i:s \G\M\T', time() + 120);
        self::assertEqualsWithDelta(120, $client->order($url)->retryAfter, 5);

        $server->retryAfter = gmdate('D, d M Y H:i:s \G\M\T', time() - 120);
        self::assertSame(0, $client->order($url)->retryAfter, 'a date in the past means now');

        $server->retryAfter = 'soon';
        self::assertNull($client->order($url)->retryAfter);
    }

    public function testAProblemCarriesItsRetryAfter(): void
    {
        $server = new FakeAcmeServer();
        $client = $this->registeredClient($server);
        $server->queueProblem('/new-order', 'rateLimited', 429, '3600');

        try {
            $client->newOrder(['www.example.test']);
            self::fail('Expected the rate limit.');
        } catch (AcmeException $e) {
            self::assertTrue($e->isType('rateLimited'));
            self::assertSame(3600, $e->retryAfter);
        }
    }

    public function testListsTheProfilesTheDirectoryOffers(): void
    {
        $server = new FakeAcmeServer();
        $server->profiles = ['tlsserver' => 'Server auth only', 'classic' => 'The usual'];

        self::assertSame(['classic' => 'The usual', 'tlsserver' => 'Server auth only'], new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate())->profiles());
        self::assertSame([], new AcmeClient(new FakeAcmeServer()->client(), $server->directoryUrl(), AccountKey::generate())->profiles());
    }

    public function testIgnoresMalformedProfiles(): void
    {
        $directory = ['newNonce' => 'n', 'newAccount' => 'a', 'newOrder' => 'o'];
        $client = static fn (array $meta): AcmeClient => new AcmeClient(new ScriptedHttpClient(ScriptedHttpClient::json($directory + ['meta' => $meta]))->client(), 'https://ca.test/dir', AccountKey::generate());

        self::assertSame([], $client(['profiles' => 'classic'])->profiles());
        self::assertSame(['classic' => ''], $client(['profiles' => ['classic' => ['x'], 0 => 'unnamed']])->profiles());
    }

    public function testDns01ValueNeedsAToken(): void
    {
        $server = new FakeAcmeServer();
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('no token');
        $client->dns01Value(new Challenge('dns-01', FakeAcmeServer::BASE.'/chall/1', null, 'pending'));
    }

    public function testUsesAnAccountRegisteredBeforeWithoutRegisteringAgain(): void
    {
        $server = new FakeAcmeServer();
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());
        $client->useAccount(FakeAcmeServer::BASE.'/account/7');

        $client->newOrder(['www.example.test']);

        self::assertSame(0, $server->accountsCreated);
        self::assertContains('POST /new-order', $server->requests);
    }

    public function testAcceptsADirectoryWithTheAcmeEndpoints(): void
    {
        $server = new FakeAcmeServer();

        new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate())->checkDirectory();

        self::assertSame(['GET /directory'], $server->requests);
    }

    public function testRejectsADirectoryWithoutTheAcmeEndpoints(): void
    {
        $client = new AcmeClient(new ScriptedHttpClient(ScriptedHttpClient::json(['newNonce' => 'n', 'meta' => []]))->client(), 'https://ca.test/dir', AccountKey::generate());

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('https://ca.test/dir is not an ACME directory: it lists no newAccount, newOrder.');
        $client->checkDirectory();
    }

    private function registeredClient(FakeAcmeServer $server): AcmeClient
    {
        $client = new AcmeClient($server->client(), $server->directoryUrl(), AccountKey::generate());
        $client->registerAccount('ops@example.test', 'kid-1', Base64UrlSecret::VALUE);

        return $client;
    }
}
