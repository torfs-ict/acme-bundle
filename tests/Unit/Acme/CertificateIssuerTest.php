<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Acme\AcmeException;
use TorfsIct\Acme\Acme\CertificateIssuer;
use TorfsIct\Acme\Acme\Dns01Solver;
use TorfsIct\Acme\Acme\OrderInvalid;
use TorfsIct\Acme\Acme\OrderStillPending;
use TorfsIct\Acme\Acme\PendingOrder;
use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Testing\FakeAcmeServer;
use TorfsIct\Acme\Testing\RecordingDns01Solver;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Testing\TestCaHierarchy;
use TorfsIct\Acme\Tests\Support\Base64UrlSecret;
use TorfsIct\Acme\Tls\Certificate;

final class CertificateIssuerTest extends TestCase
{
    private FakeAcmeServer $server;
    private AcmeClient $acme;

    protected function setUp(): void
    {
        $this->server = new FakeAcmeServer();
        $this->acme = new AcmeClient($this->server->client(), $this->server->directoryUrl(), AccountKey::generate());
        $this->acme->registerAccount('ops@example.test', 'kid-1', Base64UrlSecret::VALUE);
    }

    public function testIssuesForPreValidatedDomainsWithoutTouchingDns(): void
    {
        $persisted = [];
        $issued = new CertificateIssuer($this->acme, null, new MockClock())->issue(['www.example.test', 'example.test'], KeyType::Rsa2048, null, static function (PendingOrder $order) use (&$persisted): void {
            $persisted[] = $order;
        });

        $certificate = Certificate::fromPem($issued->chainPem);
        self::assertSame(['www.example.test', 'example.test'], $certificate->domains);
        self::assertCount(1, $persisted, 'the order is persisted before it is processed');
        self::assertSame($persisted[0]->keyPem, $issued->keyPem);
        self::assertCount(2, Certificate::splitChain($issued->chainPem), 'leaf plus intermediate');
        self::assertNotContains('POST /chall/1', $this->server->requests);
    }

    public function testSolvesDns01WhenTheAuthorizationIsPending(): void
    {
        $this->server->authorizationStatus = 'pending';
        $solver = new RecordingDns01Solver();

        $this->issuer($solver)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});

        self::assertSame(['present www.example.test', 'cleanup www.example.test'], $solver->log);
        self::assertContains('POST /chall/1', $this->server->requests);
    }

    public function testExplainsPendingAuthorizationsWithoutASolver(): void
    {
        $this->server->authorizationStatus = 'pending';

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('Check that a challenge provider covers the domain, or that it is pre-validated with the CA.');
        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});
    }

    public function testAnOrderStillProcessingIsResumedOnTheNextRun(): void
    {
        $this->server->processingPolls = 5;
        $pending = null;
        $persist = static function (PendingOrder $order) use (&$pending): void {
            $pending = $order;
        };

        try {
            $this->issuer(null, timeout: 2)->issue(['www.example.test'], KeyType::Ec256, null, $persist);
            self::fail('Expected the order to still be pending.');
        } catch (OrderStillPending $e) {
            self::assertSame('processing', $e->order->status);
        }
        self::assertInstanceOf(PendingOrder::class, $pending);

        $issued = $this->issuer(null, timeout: 60)->issue(['www.example.test'], KeyType::Ec256, $pending, static function (): void {
            self::fail('A resumed order must not be persisted (or placed) again.');
        });

        self::assertSame($pending->keyPem, $issued->keyPem);
        self::assertCount(1, array_filter($this->server->requests, static fn (string $r): bool => 'POST /new-order' === $r), 'only one order was placed');
    }

    public function testPassesReplacesAndProfile(): void
    {
        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, 'aki.serial', 'tlsserver');

        self::assertSame('aki.serial', $this->server->newOrderPayloads[0]['replaces'] ?? null);
        self::assertSame('tlsserver', $this->server->newOrderPayloads[0]['profile'] ?? null);
    }

    public function testOnlySolvesTheAuthorizationsThatAreNotValidYet(): void
    {
        $this->server->authorizationStatus = 'pending';
        $this->server->validAuthorizations = ['example.test'];
        $solver = new RecordingDns01Solver();

        $this->issuer($solver)->issue(['www.example.test', 'example.test'], KeyType::Ec256, null, static function (): void {});

        self::assertSame(['present www.example.test', 'cleanup www.example.test'], $solver->log);
    }

    public function testAnAuthorizationThatIsNeitherPendingNorValidFails(): void
    {
        $this->server->authorizationStatus = 'deactivated';

        $this->expectException(OrderInvalid::class);
        $this->expectExceptionMessage('The authorization for www.example.test is "deactivated"; a new order is needed.');
        $this->issuer(new RecordingDns01Solver())->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});
    }

    public function testAFailedValidationIsReportedAndTheRecordRemoved(): void
    {
        $this->server->authorizationStatus = 'pending';
        $this->server->challengeOutcome = 'invalid';
        $solver = new RecordingDns01Solver();

        try {
            $this->issuer($solver)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});
            self::fail('Expected the validation to fail.');
        } catch (OrderInvalid $e) {
            self::assertSame('Validation of www.example.test failed: the authorization is "invalid"; a new order is needed.', $e->getMessage());
        }
        self::assertSame(['present www.example.test', 'cleanup www.example.test'], $solver->log);
    }

    public function testGivesUpWaitingForAnAuthorizationAfterTheTimeout(): void
    {
        $this->server->authorizationStatus = 'pending';
        $this->server->challengeOutcome = 'pending';

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('Timed out after 3s waiting for the authorization of www.example.test.');
        $this->issuer(new RecordingDns01Solver(), timeout: 3)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});
    }

    public function testAFailingCleanupDoesNotMaskTheOutcome(): void
    {
        $this->server->authorizationStatus = 'pending';
        $solver = new RecordingDns01Solver();
        $solver->failCleanup = true;

        $issued = $this->issuer($solver)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});

        self::assertSame(['www.example.test'], Certificate::fromPem($issued->chainPem)->domains);
        self::assertSame(['present www.example.test', 'cleanup www.example.test'], $solver->log);
    }

    public function testAnOrderTheCaNoLongerHasIsInvalid(): void
    {
        $this->server->queue('/order/9', new MockResponse('{"type":"urn:ietf:params:acme:error:malformed","detail":"No order for ID 9"}', ['http_code' => 404]));

        $this->expectException(OrderInvalid::class);
        $this->expectExceptionMessage('The CA no longer has the ACME order https://acme.test/order/9; a new one is needed.');
        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, new PendingOrder(FakeAcmeServer::BASE.'/order/9', 'key', new \DateTimeImmutable()), static function (): void {});
    }

    public function testOtherProblemsResumingAnOrderCanBeRetried(): void
    {
        $this->server->queueProblem('/order/9', 'serverInternal', 500);

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('queued serverInternal');
        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, new PendingOrder(FakeAcmeServer::BASE.'/order/9', 'key', new \DateTimeImmutable()), static function (): void {});
    }

    public function testAnOrderTheCaRejectsIsInvalid(): void
    {
        $this->server->finalizedStatus = 'invalid';

        $this->expectException(OrderInvalid::class);
        $this->expectExceptionMessage('The ACME order https://acme.test/order/1 is invalid: CAA records forbid the CA from issuing');
        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});
    }

    public function testAnOrderEndingInAnyOtherStateIsAnError(): void
    {
        $this->server->finalizedStatus = 'expired';

        $this->expectException(AcmeException::class);
        $this->expectExceptionMessage('The ACME order https://acme.test/order/1 ended as "expired": no error detail');
        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {});
    }

    #[TestWith(['alreadyReplaced'])]
    #[TestWith(['conflict'])]
    #[TestWith(['unauthorized'])]
    public function testFallsBackToAPlainOrderWhenTheCaRefusesReplaces(string $problem): void
    {
        $this->server->rejectReplaces = $problem;

        $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, 'aki.serial');

        self::assertCount(2, $this->server->newOrderPayloads);
        self::assertSame('aki.serial', $this->server->newOrderPayloads[0]['replaces'] ?? null);
        self::assertArrayNotHasKey('replaces', $this->server->newOrderPayloads[1]);
    }

    public function testTakesTheAlternateChainThatGoesUpToThePreferredRoot(): void
    {
        $this->server->alternateChains = [TestCa::get()->pem.TestCa::get()->pem, TestCaHierarchy::get()->intermediatePem];

        $issued = $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, preferredChain: 'hierarchy root');

        self::assertSame(trim(TestCaHierarchy::get()->intermediatePem), self::top($issued->chainPem), 'the second alternate: its top certificate is issued by it');
        self::assertContains('POST /cert/1/alt/0', $this->server->requests);
        self::assertContains('POST /cert/1/alt/1', $this->server->requests);
    }

    public function testKeepsTheDefaultChainWhenItMatchesOrNothingDoes(): void
    {
        $this->server->alternateChains = [TestCaHierarchy::get()->intermediatePem];
        $this->server->queueProblem('/cert/1/alt/0', 'serverInternal', 500);

        $issued = $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, preferredChain: 'Hierarchy Root');
        self::assertSame(trim(TestCa::get()->pem), self::top($issued->chainPem), 'the alternate failed to download');

        $this->server->requests = [];
        $issued = $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, preferredChain: 'Test CA');
        self::assertSame(trim(TestCa::get()->pem), self::top($issued->chainPem));
        self::assertNotContains('POST /cert/2/alt/0', $this->server->requests, 'the default goes up to it');
    }

    public function testFollowsOnlyAlternateLinksResolvingRelativeOnes(): void
    {
        [$leaf] = TestCa::get()->issue(['www.example.test']);
        $this->server->alternateChains = [TestCaHierarchy::get()->intermediatePem];
        $this->server->queue('/cert/1', new MockResponse($leaf.TestCa::get()->pem, ['response_headers' => [
            'Replay-Nonce: nonce-cert',
            'Link: <'.FakeAcmeServer::BASE.'/directory>;rel="index", </cert/1/alt/0>; rel="alternate up"',
        ]]));

        $issued = $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, preferredChain: 'Hierarchy Root');

        self::assertSame(trim(TestCaHierarchy::get()->intermediatePem), self::top($issued->chainPem));
        self::assertContains('POST /cert/1/alt/0', $this->server->requests);
        self::assertNotContains('POST /directory', $this->server->requests, 'rel="index" is no alternate');
    }

    public function testOtherNewOrderProblemsAreNotRetried(): void
    {
        $this->server->rejectReplaces = 'rateLimited';

        try {
            $this->issuer(null)->issue(['www.example.test'], KeyType::Ec256, null, static function (): void {}, 'aki.serial');
            self::fail('Expected the rate limit to be thrown.');
        } catch (AcmeException $e) {
            self::assertTrue($e->isType('rateLimited'));
        }
        self::assertCount(1, $this->server->newOrderPayloads);
    }

    private static function top(string $chain): string
    {
        $certificates = Certificate::splitChain($chain);
        $top = end($certificates);

        return false === $top ? '' : trim($top);
    }

    private function issuer(?Dns01Solver $solver, int $timeout = 60): CertificateIssuer
    {
        return new CertificateIssuer($this->acme, $solver, new MockClock(), $timeout, 1);
    }
}
