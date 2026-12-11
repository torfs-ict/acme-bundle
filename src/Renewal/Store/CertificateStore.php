<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

/**
 * Persists what the renewal engine changes. Every method stores durably
 * before it returns, and the objects reflect the change afterwards: a run
 * that dies halfway then loses nothing, and never pays for an order twice.
 */
interface CertificateStore
{
    /**
     * The version of this certificate with that serial, if it was stored before.
     */
    public function versionBySerial(ManagedCertificate $certificate, string $serial): ?CertificateVersion;

    /**
     * Stores a new version. It isn't current until makeCurrent().
     */
    public function addVersion(ManagedCertificate $certificate, NewVersion $version): CertificateVersion;

    public function makeCurrent(ManagedCertificate $certificate, CertificateVersion $version): void;

    /**
     * Records an order before the CA processes it, so the next run can resume it.
     */
    public function savePendingOrder(ManagedCertificate $certificate, string $orderUrl, string $encryptedKey, \DateTimeImmutable $since): void;

    public function clearPendingOrder(ManagedCertificate $certificate): void;

    /**
     * Holds new orders until the CA's rate limit ends; null lifts the hold.
     */
    public function holdOrdersUntil(ManagedCertificate $certificate, ?\DateTimeImmutable $until): void;

    /**
     * Replaces a version's chain with one completed with the missing
     * intermediates, which also clears its chain problem.
     */
    public function completeChain(CertificateVersion $version, string $chainPem): void;

    public function recordInstalled(InstallTarget $target, string $serial): void;
}
