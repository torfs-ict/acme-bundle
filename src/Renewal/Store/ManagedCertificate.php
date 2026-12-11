<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

use TorfsIct\Acme\Crypto\KeyType;

/**
 * A certificate the application keeps renewed: what to order, from which
 * account, and where to install it. Read-only here: the engine changes it
 * through the CertificateStore.
 *
 * The method names match what an entity would have, and return types may be
 * narrower (an entity's own InstallTarget class, for instance), so an
 * application's entities can implement these interfaces directly.
 */
interface ManagedCertificate
{
    public function getName(): string;

    /**
     * @return non-empty-list<string> the first is the common name
     */
    public function getDomains(): array;

    public function getKeyType(): KeyType;

    /**
     * When to renew without ARI: a share of the lifetime ("33%") or days before expiry ("30d").
     */
    public function getRenewBefore(): string;

    public function getAccount(): AcmeAccount;

    /**
     * The version installed, or to install, on every target.
     */
    public function getCurrent(): ?CertificateVersion;

    /**
     * An order placed but not finished: the next run resumes it instead of
     * ordering (and paying) again.
     */
    public function getPendingOrderUrl(): ?string;

    /**
     * That order's private key, encrypted with the SecretCipher.
     */
    public function getPendingOrderKey(): ?string;

    public function getPendingSince(): ?\DateTimeImmutable;

    /**
     * Until when the CA rate-limited new orders.
     */
    public function getOrderNotBefore(): ?\DateTimeImmutable;

    /**
     * @return list<InstallTarget>
     */
    public function getTargets(): array;
}
