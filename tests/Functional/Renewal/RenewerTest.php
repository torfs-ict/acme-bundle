<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Functional\Renewal;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\AcmeProvider\AcmeProviderException;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\Cloudflare\Cloudflare;
use TorfsIct\Acme\GenericAcme\GenericAcme;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\LaravelForge\ForgeApiVersion;
use TorfsIct\Acme\LaravelForge\ForgeTarget;
use TorfsIct\Acme\LaravelForge\LaravelForge;
use TorfsIct\Acme\Renewal\Outcome;
use TorfsIct\Acme\Testing\FakeAcmeServer;
use TorfsIct\Acme\Testing\FakeCloudflareApi;
use TorfsIct\Acme\Testing\FakeForgeApi;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccount;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificate;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificateVersion;
use TorfsIct\Acme\Testing\InMemory\InMemoryInstallTarget;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Testing\TestCaHierarchy;
use TorfsIct\Acme\Tests\Support\RenewalWorld;
use TorfsIct\Acme\Tls\Certificate as TlsCertificate;
use TorfsIct\Acme\Tls\ChainVerifier;

final class RenewerTest extends TestCase
{
    use RenewalWorld;

    private string $manualChain;

    protected function setUp(): void
    {
        $this->setUpRenewalWorld();

        // The certificate installed by hand that this one takes over from: 10 days, so due after ~6.7.
        $this->manualChain = TestCa::get()->issue(['www.example.test', 'example.test'], 10)[0];
        $this->forge->certificates[1] = ['site' => FakeForgeApi::SITE, 'domain' => self::FORGE_DOMAIN, 'chain' => $this->manualChain, 'status' => 'installed', 'active' => true, 'polls' => 0];
    }

    public function testDoesNothingWhileTheServedCertificateIsFresh(): void
    {
        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Ok, $report->outcome, implode('; ', $report->errors));
        self::assertNotContains('POST /new-order', $this->acme->requests);
        self::assertFalse($report->needsAttention($this->clock->now(), 5));
        self::assertSame([], $this->store->journal, 'nothing was saved');
    }

    public function testRenewsADueCertificateAndInstallsItOnForge(): void
    {
        $this->clock->modify('+8 days');
        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        $served = TlsCertificate::fromPem((string) $this->forge->activeChain(self::FORGE_DOMAIN));
        self::assertSame($report->issuedSerial, $served->serial);
        $current = $this->certificate->getCurrent();
        self::assertSame($served->serial, $current?->getSerial());
        self::assertNull($current->getChainProblem());
        self::assertNull($this->certificate->getPendingOrderUrl());
        self::assertArrayHasKey(1, $this->forge->certificates, 'the hand-installed certificate is left alone');
        self::assertSame([], $report->problems($this->clock->now(), 14));
        self::assertStringNotContainsString('PRIVATE KEY', $current->getEncryptedKey(), 'the private key is stored encrypted');
        self::assertStringContainsString('PRIVATE KEY', $this->cipher->decrypt($current->getEncryptedKey()));
        self::assertSame($served->serial, $this->target->installedSerial);
        self::assertSame('1000', $this->target->state[LaravelForge::INSTALLED_ID] ?? null, 'the provisioner\'s state is saved');
    }

    public function testTellsCheaplyWhetherAnOrderIsNeeded(): void
    {
        self::assertTrue($this->renewer()->needsOrder($this->certificate), 'nothing issued yet');

        $report = $this->renewer()->run($this->certificate, force: true);
        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        $this->acme->requests = [];
        $this->forge->requests = [];
        self::assertFalse($this->renewer()->needsOrder($this->certificate), 'a fresh certificate');
        self::assertContains('GET /renewal-info/'.TlsCertificate::fromPem((string) $this->certificate->getCurrent()?->getChainPem())->certId(), $this->acme->requests, 'ARI is asked');
        self::assertSame([], $this->forge->requests, 'no target is touched');

        $this->clock->modify('+80 days');
        self::assertTrue($this->renewer()->needsOrder($this->certificate), 'due by its lifetime');

        $this->certificate->orderNotBefore = $this->clock->now()->modify('+1 hour');
        self::assertFalse($this->renewer()->needsOrder($this->certificate), 'held by the CA\'s rate limit');

        $this->certificate->pendingOrderUrl = FakeAcmeServer::BASE.'/order/9';
        self::assertTrue($this->renewer()->needsOrder($this->certificate), 'a pending order is resumed despite the hold');
    }

    public function testDoesNotOrderWhatCaaRecordsForbid(): void
    {
        $this->acme->caaIdentities = ['ca.test'];
        $this->publicDns = new MockHttpClient(static fn (string $method, string $url): MockResponse => new MockResponse(json_encode(['Status' => 0, 'Answer' => str_contains($url, 'name=example.test&') ? [['type' => 257, 'data' => '0 issue "other-ca.test"']] : []], \JSON_THROW_ON_ERROR)));

        $dryRun = $this->renewer()->run($this->certificate, force: true, dryRun: true);
        self::assertContains('the order would fail: CAA records at example.test don\'t let ca.test issue for www.example.test: 0 issue "other-ca.test"', $dryRun->notes);

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['CAA records at example.test don\'t let ca.test issue for www.example.test: 0 issue "other-ca.test"'], $report->errors);
        self::assertSame([], $this->acme->newOrderPayloads, 'no order placed');
        self::assertNull($this->certificate->getPendingOrderUrl());
    }

    public function testOrdersAnywayWhenCaaCannotBeLookedUp(): void
    {
        $this->acme->caaIdentities = ['ca.test'];
        $this->publicDns = new MockHttpClient(static fn (): MockResponse => new MockResponse('', ['http_code' => 503]));

        $dryRun = $this->renewer()->run($this->certificate, force: true, dryRun: true);
        self::assertContains('CAA lookup failed, ordering anyway: DNS-over-HTTPS CAA www.example.test: HTTP 503', $dryRun->notes);

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertContains('CAA lookup failed, ordering anyway: DNS-over-HTTPS CAA www.example.test: HTTP 503', $report->notes);
    }

    public function testSaysWhenNoChainGoesUpToThePreferredOne(): void
    {
        $this->account->preferredChain = 'ISRG Root X1';

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertContains('None of the CA\'s chains goes up to "ISRG Root X1"; kept its default chain.', $report->notes);
    }

    public function testSavesThePendingOrderBeforeTheCaProcessesIt(): void
    {
        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        $serial = (string) $report->issuedSerial;
        self::assertCount(5, $this->store->journal);
        self::assertStringStartsWith('savePendingOrder site '.FakeAcmeServer::BASE.'/', $this->store->journal[0]);
        self::assertSame([
            'addVersion site '.$serial,
            'makeCurrent site '.$serial,
            'clearPendingOrder site',
            'recordInstalled target 1 (Forge) '.$serial,
        ], \array_slice($this->store->journal, 1));
    }

    public function testKeepsThePendingOrderWhenTheRunDiesWhileTheCaProcessesIt(): void
    {
        $this->acme->processingPolls = 50;
        $this->acme->queueProblem('/order/1', 'serverInternal', 500);

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['ACME request to https://acme.test/order/1: queued serverInternal (urn:ietf:params:acme:error:serverInternal, HTTP 500)'], $report->errors);
        self::assertNotNull($this->certificate->getPendingOrderUrl(), 'the next run resumes it instead of paying again');
        self::assertNotNull($this->certificate->getPendingOrderKey());
    }

    public function testTheNextRenewalRemovesTheCertificateItReplaces(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        $first = $this->target->state[LaravelForge::INSTALLED_ID] ?? null;

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertSame([(int) $first], $this->forge->deleted);
    }

    public function testATakenOverCertificateIsNotNamedAsTheOneReplaced(): void
    {
        // ARI knows the hand-installed certificate, but another account issued
        // it: the CA may refuse it as replaces.
        $certId = TlsCertificate::fromPem($this->manualChain)->certId();
        self::assertNotNull($certId);
        $this->acme->knownCertIds[] = $certId;
        $this->acme->rejectReplaces = 'unauthorized';

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertCount(1, $this->acme->newOrderPayloads);
        self::assertArrayNotHasKey('replaces', $this->acme->newOrderPayloads[0]);
    }

    public function testTheNextRenewalNamesTheCertificateItReplaces(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        $current = $this->certificate->getCurrent();
        self::assertNotNull($current);
        $certId = TlsCertificate::fromPem($current->getChainPem())->certId();
        self::assertNotNull($certId);
        $this->acme->knownCertIds[] = $certId;

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertSame($certId, $this->acme->newOrderPayloads[1]['replaces'] ?? null);
    }

    public function testDoesNotInstallACertificateWhoseChainDoesNotVerify(): void
    {
        // The public roots don't include the test CA, like a chain missing its intermediate.
        $report = $this->renewer(new ChainVerifier())->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['Forge server 1, site 10 (www.example.test): not installed: the chain doesn\'t lead to a trusted root (the leaf is issued by "Test CA"): it is incomplete, or the CA isn\'t publicly trusted'], $report->errors);
        self::assertSame($this->manualChain, $this->forge->activeChain(self::FORGE_DOMAIN), 'what was served stays');
        self::assertSame([1], array_keys($this->forge->certificates), 'nothing was uploaded');
        self::assertSame($report->issuedSerial, $this->certificate->getCurrent()?->getSerial(), 'kept, so the next run alerts again instead of ordering again');
        self::assertNotNull($this->certificate->getCurrent()?->getChainProblem(), 'and flagged for the versions list');
    }

    public function testCompletesAStoredChainTheCaLeftAnIntermediateOutOfBeforeInstallingIt(): void
    {
        $hierarchy = TestCaHierarchy::get();
        [$leaf, $key] = $hierarchy->issue(['www.example.test', 'example.test']);
        $this->storeCurrent($leaf, $key, 'the chain doesn\'t lead to a trusted root');
        $this->caIssuers = new MockHttpClient(new MockResponse($hierarchy->intermediateDer()));

        $report = $this->renewer($hierarchy->chainVerifier())->run($this->certificate);

        self::assertSame(Outcome::Reinstalled, $report->outcome, implode('; ', $report->errors));
        self::assertContains('The CA left out an intermediate; completed the chain from '.TestCaHierarchy::INTERMEDIATE_URL.'.', $report->notes);
        self::assertSame($leaf.$hierarchy->intermediatePem, $this->forge->activeChain(self::FORGE_DOMAIN), 'installed with its intermediate');
        self::assertNull($this->certificate->getCurrent()?->getChainProblem(), 'and no longer flagged');
        self::assertSame($leaf.$hierarchy->intermediatePem, $this->certificate->getCurrent()?->getChainPem());
    }

    public function testReinstallsATargetThatServesTheCurrentCertificateWithAChainThatDoesNotVerify(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $leaf = $this->servingAnIncompleteCopy($hierarchy);
        $this->caIssuers = new MockHttpClient(new MockResponse($hierarchy->intermediateDer()));

        $report = $this->renewer($hierarchy->chainVerifier())->run($this->certificate);

        self::assertSame(Outcome::Reinstalled, $report->outcome, implode('; ', $report->errors));
        self::assertSame($leaf.$hierarchy->intermediatePem, $this->forge->activeChain(self::FORGE_DOMAIN), 'installed again, with its intermediate');
        self::assertTrue($report->targets[0]->probe?->trusted);
        self::assertSame(0, $this->newOrders(), 'no new certificate was ordered');
    }

    public function testDryRunReportsATargetWhoseChainDoesNotVerify(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $leaf = $this->servingAnIncompleteCopy($hierarchy);

        $report = $this->renewer($hierarchy->chainVerifier())->run($this->certificate, dryRun: true);

        self::assertSame(Outcome::Ok, $report->outcome, implode('; ', $report->errors));
        self::assertStringContainsString(\sprintf('Forge server 1, site 10 (www.example.test) serves serial %s, but its chain doesn\'t verify (', TlsCertificate::fromPem($leaf)->serial), implode("\n", $report->notes));
        self::assertStringContainsString('); it would be reinstalled', implode("\n", $report->notes));
        self::assertSame($leaf, $this->forge->activeChain(self::FORGE_DOMAIN));
    }

    public function testLeavesATargetWhoseChainCannotBeCompletedUntouched(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $leaf = $this->servingAnIncompleteCopy($hierarchy); // and the CA issuers URL answers 404

        $report = $this->renewer($hierarchy->chainVerifier())->run($this->certificate);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringStartsWith('Forge server 1, site 10 (www.example.test): not installed: the chain doesn\'t lead to a trusted root', $report->errors[0]);
        self::assertSame($leaf, $this->forge->activeChain(self::FORGE_DOMAIN), 'what was served stays');
        self::assertSame([1], array_keys($this->forge->certificates), 'nothing was uploaded');
    }

    public function testAnInstallThatStillServesAChainThatDoesNotVerifyIsReported(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $this->staleChain = $this->servingAnIncompleteCopy($hierarchy); // e.g. a balancer that drops the intermediate
        $this->caIssuers = new MockHttpClient(new MockResponse($hierarchy->intermediateDer()));

        $report = $this->renewer($hierarchy->chainVerifier())->run($this->certificate);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringStartsWith('Forge server 1, site 10 (www.example.test): installed, but 192.0.2.10 still serves a chain that doesn\'t verify: ', $report->errors[0]);
        self::assertNotNull($report->targets[0]->action, 'the install itself went through');
    }

    public function testReinstallsWhenATargetServesSomethingElse(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        $this->forge->activate(1); // someone switched back by hand

        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Reinstalled, $report->outcome, implode('; ', $report->errors));
        self::assertSame($this->certificate->getCurrent()?->getSerial(), TlsCertificate::fromPem((string) $this->forge->activeChain(self::FORGE_DOMAIN))->serial);
        self::assertSame(1, $this->newOrders(), 'no new certificate was ordered');
    }

    public function testInstallsOnATargetThatHasNeverHadTheCurrentCertificate(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        // A target added later, on a site without TLS yet: nothing readable there.
        $this->target->installedSerial = null;
        $this->forge->certificates = [];

        $dry = $this->renewer()->run($this->certificate, dryRun: true);
        self::assertContains(\sprintf('Forge server 1, site 10 (www.example.test) doesn\'t have serial %s yet; it would be installed', $this->certificate->getCurrent()?->getSerial()), $dry->notes);

        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Reinstalled, $report->outcome, implode('; ', $report->errors));
        $serial = $this->certificate->getCurrent()?->getSerial();
        self::assertSame($serial, TlsCertificate::fromPem((string) $this->forge->activeChain(self::FORGE_DOMAIN))->serial);
        self::assertSame($serial, $this->target->installedSerial);
    }

    public function testLeavesATargetThatHasTheCertificateWhenNothingCanBeRead(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        $this->forge->certificates = []; // e.g. a firewall in the way of the probe

        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Ok, $report->outcome, implode('; ', $report->errors));
        self::assertSame([], $this->forge->certificates, 'not installed again');
    }

    public function testUsesTheStoredVersionWhenTheCaHandsBackACertificateItIssuedBefore(): void
    {
        $first = $this->renewer()->run($this->certificate, force: true);
        $this->acme->reissuePrevious = true;

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertSame($first->issuedSerial, $report->issuedSerial);
        self::assertContains(\sprintf('The CA handed back serial %s, which was issued before; that version is used again.', $first->issuedSerial), $report->notes);
        self::assertCount(1, $this->certificate->versions, 'not stored twice');
        self::assertNull($this->certificate->getPendingOrderUrl());
    }

    public function testAnOrderTheCaIsStillProcessingIsFinishedOnALaterRun(): void
    {
        $this->acme->processingPolls = 50;
        $first = $this->renewer()->run($this->certificate, force: true, orderTimeoutSeconds: 3);

        self::assertSame(Outcome::Pending, $first->outcome, implode('; ', $first->errors));
        self::assertNotNull($this->certificate->getPendingOrderUrl());
        self::assertNotNull($first->pendingSince);

        $this->acme->processingPolls = 0;
        $second = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Renewed, $second->outcome, implode('; ', $second->errors));
        self::assertNull($this->certificate->getPendingOrderUrl());
        self::assertSame(1, $this->newOrders());
    }

    public function testDryRunReportsWithoutOrdering(): void
    {
        $this->clock->modify('+8 days 12 hours');
        $report = $this->renewer()->status($this->certificate);

        self::assertSame(Outcome::Due, $report->outcome);
        self::assertNotContains('POST /new-order', $this->acme->requests);
        self::assertTrue($report->needsAttention($this->clock->now(), 14), 'the served 10-day certificate has under a sixth of its lifetime left');
        self::assertSame([], $this->store->journal, 'nothing was saved');
    }

    public function testAFailedInstallIsReported(): void
    {
        $this->forge->failInstall = true;
        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringContainsString('could not install', $report->errors[0]);
        self::assertNotNull($this->certificate->getCurrent(), 'the issued certificate is kept for the next attempt');
        self::assertNull($this->target->installedSerial);
    }

    public function testKeepsWhatTheProvisionerRecordedBeforeAFailedInstall(): void
    {
        $this->target->state = [LaravelForge::INSTALLED_ID => '1', 'other' => 'kept'];
        $this->forge->failEnable = true;
        $this->forge->activateOnInstall = false;

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame([LaravelForge::INSTALLED_ID => '1', 'other' => 'kept'], $this->target->state, 'saved after the failure, unchanged');
    }

    public function testReinstallRollsBackToAStoredVersion(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        $first = $this->certificate->getCurrent();
        self::assertNotNull($first);
        $this->renewer()->run($this->certificate, force: true);

        $report = $this->renewer()->reinstall($this->certificate, $first);

        self::assertSame(Outcome::Reinstalled, $report->outcome, implode('; ', $report->errors));
        self::assertSame($first->getSerial(), TlsCertificate::fromPem((string) $this->forge->activeChain(self::FORGE_DOMAIN))->serial);
        self::assertSame($first->getSerial(), $this->certificate->getCurrent()?->getSerial());
    }

    public function testLeavesATargetAloneThatServesTheCurrentCertificate(): void
    {
        $this->renewer()->run($this->certificate, force: true);

        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Ok, $report->outcome, implode('; ', $report->errors));
        self::assertSame($this->certificate->getCurrent()?->getSerial(), $report->targets[0]->probe?->certificate?->serial);
        self::assertNull($report->targets[0]->action);
    }

    public function testDryRunOnlyReportsATargetThatWouldBeReinstalled(): void
    {
        $this->renewer()->run($this->certificate, force: true);
        $this->forge->activate(1);

        $report = $this->renewer()->run($this->certificate, dryRun: true);

        self::assertSame(Outcome::Ok, $report->outcome, implode('; ', $report->errors));
        self::assertStringContainsString('it would be reinstalled', $report->notes[0]);
        self::assertSame($this->manualChain, $this->forge->activeChain(self::FORGE_DOMAIN));
    }

    public function testAnOrderTheCaRejectsIsDropped(): void
    {
        $this->acme->finalizedStatus = 'invalid';

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringContainsString('is invalid: CAA records forbid', $report->errors[0]);
        self::assertNull($this->certificate->getPendingOrderUrl(), 'the next run places a new order');
    }

    public function testAnOrderWhoseAuthorizationFailedIsDropped(): void
    {
        $this->acme->authorizationStatus = 'deactivated';

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringContainsString('is "deactivated"; a new order is needed', $report->errors[0]);
        self::assertNull($this->certificate->getPendingOrderUrl(), 'the next run places a new order');
    }

    public function testARateLimitHoldsNewOrdersUntilTheCaSaysSo(): void
    {
        $this->acme->queueProblem('/new-order', 'rateLimited', 429, '86400');
        $limited = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $limited->outcome);
        self::assertStringContainsString('queued rateLimited', $limited->errors[0]);
        self::assertStringContainsString('no new order until', $limited->errors[0]);
        self::assertSame($this->clock->now()->getTimestamp() + 86400, $this->certificate->getOrderNotBefore()?->getTimestamp());

        $this->clock->modify('+12 hours');
        $held = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Due, $held->outcome, implode('; ', $held->errors));
        self::assertStringContainsString('the CA rate-limited new orders until', $held->notes[0]);
        self::assertCount(1, $held->targets);
        self::assertSame(1, $this->newOrders(), 'no order while held, even forced');

        $this->clock->modify('+13 hours');
        $renewed = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $renewed->outcome, implode('; ', $renewed->errors));
        self::assertNull($this->certificate->getOrderNotBefore());
    }

    public function testARateLimitWithoutRetryAfterHoldsNothing(): void
    {
        $this->acme->queueProblem('/new-order', 'rateLimited', 429);

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringContainsString('queued rateLimited', $report->errors[0]);
        self::assertNull($this->certificate->getOrderNotBefore(), 'the next run simply tries again');
    }

    public function testAnInstallThatIsNotServedInTimeIsReported(): void
    {
        $this->staleChain = $this->manualChain;

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringContainsString('192.0.2.10 still serves serial '.TlsCertificate::fromPem($this->manualChain)->serial.' after 60s', $report->errors[0]);
        self::assertNotNull($report->targets[0]->action, 'the install itself went through');
    }

    public function testReinstallNeedsAStoredCertificate(): void
    {
        self::assertSame(['no certificate has been issued yet'], $this->renewer()->reinstall($this->certificate)->errors);
    }

    public function testIgnoresAServedCertificateForOtherNames(): void
    {
        $this->forge->certificates[1]['chain'] = TestCa::get()->issue(['other.example.test'])[0];

        $report = $this->renewer()->run($this->certificate, dryRun: true);

        self::assertSame(Outcome::Due, $report->outcome);
        self::assertSame('no certificate yet', $report->reason);
    }

    public function testFallsBackToTheLifetimeRuleWhenAriFails(): void
    {
        $this->acme->queue('/directory', new MockResponse('', ['http_code' => 503]));

        $report = $this->renewer()->run($this->certificate);

        self::assertSame(Outcome::Ok, $report->outcome, implode('; ', $report->errors));
        self::assertStringStartsWith('ARI lookup failed, falling back to the lifetime rule: Could not load the ACME directory', $report->notes[0]);
    }

    public function testATargetWithoutAProvisionerFailsTheRun(): void
    {
        $certificate = new InMemoryCertificate('other', $this->account, ['www.example.test'], targets: [new InMemoryInstallTarget(null, 'target 1 (Test CA)')]);

        $report = $this->renewer()->run($certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['target 1 (Test CA): install failed: Target "target 1 (Test CA)" has no provisioner.'], $report->errors);
        self::assertStringStartsWith('could not determine the address to check: ', (string) $report->targets[0]->probe?->error);
        self::assertNotNull($certificate->getCurrent(), 'the certificate was issued before installing failed');
    }

    public function testReportsAnAccountWithoutEabCredentials(): void
    {
        $this->account->provider = new GenericAcme($this->acme->directoryUrl(), null);

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['https://acme.test/directory requires External Account Binding, but no EAB credentials are available.'], $report->errors);
    }

    public function testReportsAProviderThatHasNoCredentialsYet(): void
    {
        $this->certificate->account = new InMemoryAcmeAccount(new class($this->acme->directoryUrl()) implements AcmeProvider {
            public function __construct(private readonly string $directoryUrl)
            {
            }

            public function directoryUrl(): string
            {
                return $this->directoryUrl;
            }

            public function externalAccountBinding(): ?ExternalAccountBinding
            {
                throw new AcmeProviderException('Account "reseller" has no EAB credentials yet: prepare a certificate on it first.');
            }
        }, 'reseller');

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['Account "reseller" has no EAB credentials yet: prepare a certificate on it first.'], $report->errors);
    }

    public function testInstallsThroughForgesLegacyApi(): void
    {
        $this->forge->certificates = [];
        $this->target->provisioner = new ForgeApis($this->forge->client(), $this->clock)
            ->provisioner($this->forge->credentials(), new ForgeTarget(1, FakeForgeApi::SITE, api: ForgeApiVersion::Legacy));

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertSame($report->issuedSerial, TlsCertificate::fromPem((string) $this->forge->activeSiteChain())->serial);
        self::assertContains('POST /v1/servers/1/sites/10/certificates', $this->forge->requests);
    }

    public function testAnswersDns01ThroughTheChallengeProviderThatCoversTheDomain(): void
    {
        $cloudflare = new FakeCloudflareApi(['example.test']);
        $this->challengeProviders = [new Cloudflare(new FakeCloudflareApi(['elsewhere.test'])), new Cloudflare($cloudflare)];
        $this->acme->authorizationStatus = 'pending';
        $served = [];
        // Public DNS serves whatever TXT records the fake zone holds right now.
        $this->publicDns = new MockHttpClient(static function (string $method, string $url) use ($cloudflare, &$served): MockResponse {
            parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
            $answers = [];
            foreach ($cloudflare->records as $record) {
                if ('TXT' === $record->type && $record->name === ($query['name'] ?? null)) {
                    $answers[] = ['type' => 16, 'data' => '"'.$record->value().'"'];
                    $served[] = $record->value();
                }
            }

            return new MockResponse((string) json_encode(['Status' => 0, 'Answer' => $answers]));
        });

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertNotSame([], $served);
        self::assertSame(['create TXT _acme-challenge.www.example.test '.$served[0], 'delete rec-1'], $cloudflare->calls);
        self::assertSame([], $cloudflare->records, 'the challenge records are removed again');
    }

    public function testFailsWhenNoChallengeProviderCoversADomain(): void
    {
        $this->challengeProviders = [new Cloudflare(new FakeCloudflareApi(['elsewhere.test']))];
        $this->acme->authorizationStatus = 'pending';

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertSame(['No challenge provider covers www.example.test: configure one (e.g. Cloudflare) whose DNS holds that domain.'], $report->errors);
    }

    public function testLogsWhatItDoes(): void
    {
        $log = [];
        $renewer = $this->renewer();
        $renewer->setLogger(static function (string $message) use (&$log): void {
            $log[] = $message;
        });

        $renewer->run($this->certificate, force: true);

        self::assertCount(4, $log);
        self::assertSame('site: requesting a new certificate (forced)', $log[0]);
        self::assertSame('site: order placed, waiting up to 300s for the CA to issue it', $log[1]);
        self::assertStringStartsWith('site: issued serial ', $log[2]);
        self::assertSame('site: installing on Forge server 1, site 10 (www.example.test)', $log[3]);
    }

    public function testReportsAFailureOutsideTheRenewalItself(): void
    {
        $this->acme->queueProblem('/new-order', 'malformed');

        $report = $this->renewer()->run($this->certificate, force: true);

        self::assertSame(Outcome::Failed, $report->outcome);
        self::assertStringContainsString('queued malformed', $report->errors[0]);
    }

    private function storeCurrent(string $leaf, string $key, ?string $chainProblem = null): InMemoryCertificateVersion
    {
        $parsed = TlsCertificate::fromPem($leaf);
        $version = new InMemoryCertificateVersion($parsed->serial, $parsed->notBefore, $parsed->notAfter, $leaf, $this->cipher->encrypt($key), $this->clock->now(), $chainProblem);
        $this->certificate->versions[] = $version;
        $this->certificate->current = $version;

        return $version;
    }

    /**
     * The current version is a leaf without its intermediate, and the target
     * serves exactly that: a copy installed before chains were completed.
     */
    private function servingAnIncompleteCopy(TestCaHierarchy $hierarchy): string
    {
        [$leaf, $key] = $hierarchy->issue(['www.example.test', 'example.test']);
        $this->target->installedSerial = $this->storeCurrent($leaf, $key)->serial;
        $this->forge->certificates[1]['chain'] = $leaf;

        return $leaf;
    }

    private function newOrders(): int
    {
        return \count(array_filter($this->acme->requests, static fn (string $r): bool => 'POST /new-order' === $r));
    }
}
