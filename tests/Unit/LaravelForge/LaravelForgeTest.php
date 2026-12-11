<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\LaravelForge;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use TorfsIct\Acme\Acme\IssuedCertificate;
use TorfsIct\Acme\LaravelForge\ForgeApiVersion;
use TorfsIct\Acme\LaravelForge\ForgeTarget;
use TorfsIct\Acme\LaravelForge\LaravelForge;
use TorfsIct\Acme\Provisioner\InstallContext;
use TorfsIct\Acme\Provisioner\ProbeEndpoint;
use TorfsIct\Acme\Provisioner\TargetState;
use TorfsIct\Acme\Testing\FakeForgeApi;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Util\ApiException;

final class LaravelForgeTest extends TestCase
{
    private FakeForgeApi $forge;
    private MockClock $clock;
    private TargetState $state;

    protected function setUp(): void
    {
        $this->forge = new FakeForgeApi([99 => 'other.example.test', 100 => 'www.example.test']);
        $this->clock = new MockClock('2026-01-01 00:00:00');
        $this->state = new TargetState();
    }

    public function testInstallsOnTheMatchingDomainAndWaitsUntilItIsActive(): void
    {
        $certificate = self::certificate();

        $summary = $this->forge(domain: 'WWW.Example.Test')->install($this->context(), $certificate);

        self::assertSame('installed and activated as Forge certificate 1000', $summary);
        self::assertSame(100, $this->forge->certificates[1000]['domain']);
        self::assertSame($certificate->chainPem, $this->forge->activeChain(100));
        self::assertSame('1000', $this->state->get(LaravelForge::INSTALLED_ID));
        self::assertSame('2026-01-01 00:00:10', $this->clock->now()->format('Y-m-d H:i:s'));
    }

    public function testDefaultsToTheCertificatesFirstDomain(): void
    {
        $this->forge()->install($this->context(), self::certificate());

        self::assertSame(100, $this->forge->certificates[1000]['domain']);
    }

    public function testRemovesTheCertificateItInstalledBefore(): void
    {
        $forge = $this->forge();
        $forge->install($this->context(), self::certificate());

        $summary = $forge->install($this->context(), self::certificate());

        self::assertSame('installed and activated as Forge certificate 1001, removed previous certificate 1000', $summary);
        self::assertSame([1000], $this->forge->deleted);
    }

    public function testKeepsQuietWhenThePreviousCertificateIsAlreadyGone(): void
    {
        $this->state->set(LaravelForge::INSTALLED_ID, '999');

        self::assertSame('installed and activated as Forge certificate 1000', $this->forge()->install($this->context(), self::certificate()));
    }

    public function testReportsWhenThePreviousCertificateCannotBeRemoved(): void
    {
        $this->state->set(LaravelForge::INSTALLED_ID, '999');
        $this->forge->deleteFailure = new ApiException('Server Error', 500);

        $summary = $this->forge()->install($this->context(), self::certificate());

        self::assertSame('installed and activated as Forge certificate 1000 (could not remove previous certificate 999: Forge DELETE /servers/1/sites/10/domains/100/certificates/999: HTTP 500: Server Error)', $summary);
        self::assertSame('1000', $this->state->get(LaravelForge::INSTALLED_ID));
    }

    public function testDoesNotRemoveTheCertificateItJustInstalled(): void
    {
        $this->state->set(LaravelForge::INSTALLED_ID, '1000');
        $this->forge->deleteFailure = new ApiException('must not be called', 500);

        self::assertSame('installed and activated as Forge certificate 1000', $this->forge()->install($this->context(), self::certificate()));
    }

    public function testActivatesACertificateForgeInstalledInactive(): void
    {
        $this->forge->activateOnInstall = false;

        $summary = $this->forge()->install($this->context(), $certificate = self::certificate());

        self::assertSame('installed and activated as Forge certificate 1000', $summary);
        self::assertSame($certificate->chainPem, $this->forge->activeChain(100));
        self::assertSame('2026-01-01 00:00:15', $this->clock->now()->format('Y-m-d H:i:s'));
    }

    public function testFailsWhenActivationFails(): void
    {
        $this->forge->activateOnInstall = false;
        $this->forge->failEnable = true;

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge installed certificate 1000 on Forge server 1, site 10 (www.example.test) but did not activate it (status "failed-enabling").');
        $this->forge()->install($this->context(), self::certificate());
    }

    public function testFailsWhenForgeCannotInstallTheCertificate(): void
    {
        $this->forge->failInstall = true;

        try {
            $this->forge()->install($this->context(), self::certificate());
            self::fail('Expected an ApiException.');
        } catch (ApiException $e) {
            self::assertSame('Forge could not install the certificate on Forge server 1, site 10 (www.example.test) (status "failed").', $e->getMessage());
        }
        self::assertNull($this->state->get(LaravelForge::INSTALLED_ID));
    }

    public function testGivesUpWaitingAfterTheTimeout(): void
    {
        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge certificate 1000 on Forge server 1, site 10 (www.example.test) is still "installing" after 5s.');
        $this->forge(timeout: 5)->install($this->context(), self::certificate());
    }

    public function testRefusesASiteWithoutTheDomain(): void
    {
        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge site 10 on server 1 has no domain idp.example.test; set the install target\'s domain to one of its domains.');
        $this->forge(domain: 'idp.example.test')->install($this->context(), self::certificate());
    }

    public function testProbesTheServerAddressUnlessConfiguredOtherwise(): void
    {
        self::assertEquals(new ProbeEndpoint('www.example.test', '192.0.2.10'), $this->forge()->probeEndpoint($this->context()));
        self::assertEquals(new ProbeEndpoint('www.example.test', '198.51.100.7'), $this->forge(connectTo: '198.51.100.7')->probeEndpoint($this->context()));
        self::assertSame(60, $this->forge()->propagationSeconds());
    }

    public function testDescribesTheTargetByIdsUntilItRemembersTheNames(): void
    {
        self::assertSame('Forge server 1, site 10 (www.example.test)', $this->forge()->describe($this->context()));

        $this->forge()->remember($this->context());

        self::assertSame('web-1', $this->state->get(LaravelForge::SERVER_NAME));
        self::assertSame('www.example.test', $this->state->get(LaravelForge::SITE_NAME));
        self::assertSame('Forge server web-1, site www.example.test', $this->forge()->describe($this->context()));
        self::assertSame('Forge server web-1, site www.example.test (other.example.test)', $this->forge(domain: 'other.example.test')->describe($this->context()));
    }

    public function testRemembersNoSiteNameForASiteThatIsGone(): void
    {
        new LaravelForge($this->forge->api(), new ForgeTarget(1, 11), $this->clock)->remember($this->context());

        self::assertSame('web-1', $this->state->get(LaravelForge::SERVER_NAME));
        self::assertNull($this->state->get(LaravelForge::SITE_NAME));
    }

    public function testRememberingFailsWithTheApi(): void
    {
        $this->forge->sitesFailure = new ApiException('Too Many Attempts.', 429);

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge GET /servers/1/sites: HTTP 429: Too Many Attempts.');
        $this->forge()->remember($this->context());
    }

    public function testInstallsOnTheSiteThroughTheLegacyApi(): void
    {
        $certificate = self::certificate();

        $summary = $this->legacy()->install($this->context(), $certificate);

        self::assertSame('installed and activated as Forge certificate 1000', $summary);
        self::assertNull($this->forge->certificates[1000]['domain'], 'a site certificate, not a domain record\'s');
        self::assertSame($certificate->chainPem, $this->forge->activeSiteChain());
        self::assertNull($this->forge->activeChain(100));
        self::assertSame('1000', $this->state->get(LaravelForge::INSTALLED_ID));
        self::assertSame(['POST /v1/servers/1/sites/10/certificates', 'GET /v1/servers/1/sites/10/certificates/1000', 'GET /v1/servers/1/sites/10/certificates/1000'], $this->forge->requests);
    }

    public function testActivatesAndReplacesThroughTheLegacyApi(): void
    {
        $this->forge->activateOnInstall = false;
        $legacy = $this->legacy();
        $legacy->install($this->context(), self::certificate());

        $summary = $legacy->install($this->context(), $second = self::certificate());

        self::assertSame('installed and activated as Forge certificate 1001, removed previous certificate 1000', $summary);
        self::assertSame($second->chainPem, $this->forge->activeSiteChain());
        self::assertContains('POST /v1/servers/1/sites/10/certificates/1001/activate', $this->forge->requests);
        self::assertContains('DELETE /v1/servers/1/sites/10/certificates/1000', $this->forge->requests);
    }

    public function testFailsWhenForgeCannotInstallThroughTheLegacyApi(): void
    {
        $this->forge->failInstall = true;

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge could not install the certificate on Forge server 1, site 10 (www.example.test) (status "failed").');
        $this->legacy()->install($this->context(), self::certificate());
    }

    public function testFailsWhenActivationFailsThroughTheLegacyApi(): void
    {
        $this->forge->activateOnInstall = false;
        $this->forge->failEnable = true;

        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('Forge installed certificate 1000 on Forge server 1, site 10 (www.example.test) but did not activate it (status "failed-enabling").');
        $this->legacy()->install($this->context(), self::certificate());
    }

    public function testProbesAndRemembersThroughTheLegacyApi(): void
    {
        $legacy = $this->legacy();
        $legacy->remember($this->context());

        self::assertEquals(new ProbeEndpoint('www.example.test', '192.0.2.10'), $legacy->probeEndpoint($this->context()));
        self::assertSame('Forge server web-1, site www.example.test', $legacy->describe($this->context()));
    }

    private function legacy(): LaravelForge
    {
        return new LaravelForge($this->forge->legacyApi(), new ForgeTarget(1, 10, api: ForgeApiVersion::Legacy), $this->clock, 60);
    }

    private function forge(?string $domain = null, ?string $connectTo = null, int $timeout = 60): LaravelForge
    {
        return new LaravelForge($this->forge->api(), new ForgeTarget(1, 10, $domain, $connectTo), $this->clock, $timeout);
    }

    private function context(): InstallContext
    {
        return new InstallContext(['www.example.test', 'example.test'], $this->state);
    }

    private static function certificate(): IssuedCertificate
    {
        [$chain, $key] = TestCa::get()->issue(['www.example.test']);

        return new IssuedCertificate($chain, $key);
    }
}
