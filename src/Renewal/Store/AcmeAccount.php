<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

/**
 * An ACME account as the application stores it. Read-only here: changes go
 * through the AcmeAccountStore.
 */
interface AcmeAccount
{
    public function getName(): string;

    public function getEmail(): string;

    /**
     * The ACME profile new orders ask for (e.g. "shortlived"), or null for the CA's default.
     */
    public function getProfile(): ?string;

    /**
     * The account key's PEM, encrypted with the SecretCipher; null until first used.
     */
    public function getEncryptedKey(): ?string;

    public function getAccountUrl(): ?string;

    /**
     * Whether the account URL was registered at this directory, with this EAB
     * key id: when either changed, the account registers again.
     */
    public function isRegisteredAt(string $directoryUrl, ?string $eabKid): bool;
}
