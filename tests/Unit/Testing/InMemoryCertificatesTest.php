<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Testing;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\LetsEncrypt\LetsEncrypt;
use TorfsIct\Acme\Provisioner\TargetState;
use TorfsIct\Acme\Renewal\Store\CertificateVersion;
use TorfsIct\Acme\Renewal\Store\InstallTarget;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;
use TorfsIct\Acme\Renewal\Store\NewVersion;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccount;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificate;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificateStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificateVersion;
use TorfsIct\Acme\Testing\InMemory\InMemoryInstallTarget;
use TorfsIct\Acme\Testing\InMemory\InMemoryTargetProvisioning;

final class InMemoryCertificatesTest extends TestCase
{
    public function testStoresANewVersionAsGiven(): void
    {
        $certificate = new InMemoryCertificate('site', new InMemoryAcmeAccount(LetsEncrypt::staging()), ['www.example.test']);
        $store = new InMemoryCertificateStore();

        $version = $store->addVersion($certificate, new NewVersion('0a', new \DateTimeImmutable('2026-01-01'), new \DateTimeImmutable('2026-04-01'), 'chain', 'key', new \DateTimeImmutable('2026-01-02'), 'incomplete'));
        $store->completeChain($version, 'chain+intermediate');

        self::assertSame($version, $store->versionBySerial($certificate, '0a'));
        self::assertNull($store->versionBySerial($certificate, '0b'));
        self::assertSame('2026-01-01', $version->getNotBefore()->format('Y-m-d'));
        self::assertSame('2026-04-01', $version->getNotAfter()->format('Y-m-d'));
        self::assertSame('2026-01-02', $version->getIssuedAt()->format('Y-m-d'));
        self::assertSame('chain+intermediate', $version->getChainPem());
        self::assertNull($version->getChainProblem());
        self::assertSame(['addVersion site 0a', 'completeChain 0a'], $store->journal);
    }

    public function testKeepsTheProvisionersStateOnTheTarget(): void
    {
        $target = new InMemoryInstallTarget(null, 'target 1 (Forge)', ['a' => '1']);
        $targets = new InMemoryTargetProvisioning();

        $state = $targets->state($target);
        $state->set('b', '2');
        $targets->saveState($target, $state);

        self::assertSame(['a' => '1', 'b' => '2'], $target->state);
        self::assertSame('target 1 (Forge)', $targets->fallbackLabel($target));
    }

    public function testRefusesACertificateItDoesNotKeep(): void
    {
        $this->expectException(\LogicException::class);
        new InMemoryCertificateStore()->clearPendingOrder(self::createStub(ManagedCertificate::class));
    }

    public function testRefusesAVersionItDoesNotKeep(): void
    {
        $this->expectException(\LogicException::class);
        new InMemoryCertificateStore()->completeChain(self::createStub(CertificateVersion::class), 'chain');
    }

    public function testRefusesATargetItDoesNotKeep(): void
    {
        $this->expectException(\LogicException::class);
        new InMemoryCertificateStore()->recordInstalled(self::createStub(InstallTarget::class), '0a');
    }

    public function testDoesNotResolveATargetItDoesNotKnow(): void
    {
        $this->expectException(\LogicException::class);
        new InMemoryTargetProvisioning()->saveState(self::createStub(InstallTarget::class), new TargetState());
    }

    public function testVersionsAreMadeFromWhatTheEngineStores(): void
    {
        $version = InMemoryCertificateVersion::from(new NewVersion('0a', new \DateTimeImmutable(), new \DateTimeImmutable(), 'chain', 'key', new \DateTimeImmutable(), null));

        self::assertSame('0a', $version->getSerial());
        self::assertSame('key', $version->getEncryptedKey());
    }
}
