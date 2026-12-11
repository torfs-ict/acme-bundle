<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\Renewal\Store\CertificateStore;
use TorfsIct\Acme\Renewal\Store\CertificateVersion;
use TorfsIct\Acme\Renewal\Store\InstallTarget;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;
use TorfsIct\Acme\Renewal\Store\NewVersion;

/**
 * Stores InMemoryCertificate's changes on the objects themselves, and notes
 * every call in $journal, so a test can check what was saved when.
 */
final class InMemoryCertificateStore implements CertificateStore
{
    /** @var list<string> */
    public array $journal = [];

    public function versionBySerial(ManagedCertificate $certificate, string $serial): ?CertificateVersion
    {
        return array_find(self::inMemory($certificate)->versions, static fn (CertificateVersion $v): bool => $v->getSerial() === $serial);
    }

    public function addVersion(ManagedCertificate $certificate, NewVersion $version): CertificateVersion
    {
        $stored = InMemoryCertificateVersion::from($version);
        self::inMemory($certificate)->versions[] = $stored;
        $this->journal[] = \sprintf('addVersion %s %s', $certificate->getName(), $version->serial);

        return $stored;
    }

    public function makeCurrent(ManagedCertificate $certificate, CertificateVersion $version): void
    {
        self::inMemory($certificate)->current = $version;
        $this->journal[] = \sprintf('makeCurrent %s %s', $certificate->getName(), $version->getSerial());
    }

    public function savePendingOrder(ManagedCertificate $certificate, string $orderUrl, string $encryptedKey, \DateTimeImmutable $since): void
    {
        $certificate = self::inMemory($certificate);
        $certificate->pendingOrderUrl = $orderUrl;
        $certificate->pendingOrderKey = $encryptedKey;
        $certificate->pendingSince = $since;
        $this->journal[] = \sprintf('savePendingOrder %s %s', $certificate->getName(), $orderUrl);
    }

    public function clearPendingOrder(ManagedCertificate $certificate): void
    {
        $certificate = self::inMemory($certificate);
        $certificate->pendingOrderUrl = null;
        $certificate->pendingOrderKey = null;
        $certificate->pendingSince = null;
        $this->journal[] = 'clearPendingOrder '.$certificate->getName();
    }

    public function holdOrdersUntil(ManagedCertificate $certificate, ?\DateTimeImmutable $until): void
    {
        self::inMemory($certificate)->orderNotBefore = $until;
        $this->journal[] = \sprintf('holdOrdersUntil %s %s', $certificate->getName(), $until?->format(\DATE_ATOM) ?? 'null');
    }

    public function completeChain(CertificateVersion $version, string $chainPem): void
    {
        if (!$version instanceof InMemoryCertificateVersion) {
            throw new \LogicException(\sprintf('%s only stores %s, not %s.', self::class, InMemoryCertificateVersion::class, $version::class));
        }
        $version->chainPem = $chainPem;
        $version->chainProblem = null;
        $this->journal[] = 'completeChain '.$version->getSerial();
    }

    public function recordInstalled(InstallTarget $target, string $serial): void
    {
        if (!$target instanceof InMemoryInstallTarget) {
            throw new \LogicException(\sprintf('%s only stores %s, not %s.', self::class, InMemoryInstallTarget::class, $target::class));
        }
        $target->installedSerial = $serial;
        $this->journal[] = \sprintf('recordInstalled %s %s', $target->label, $serial);
    }

    private static function inMemory(ManagedCertificate $certificate): InMemoryCertificate
    {
        return $certificate instanceof InMemoryCertificate ? $certificate : throw new \LogicException(\sprintf('%s only stores %s, not %s.', self::class, InMemoryCertificate::class, $certificate::class));
    }
}
