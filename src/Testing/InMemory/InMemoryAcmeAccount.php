<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;

/**
 * An ACME account held in memory, with its CA right on it (see
 * InMemoryAcmeProviders): for tests, and as a reference for implementing
 * AcmeAccount on an entity.
 */
final class InMemoryAcmeAccount implements AcmeAccount
{
    public ?string $encryptedKey = null;
    public ?string $accountUrl = null;
    public ?string $registeredDirectoryUrl = null;
    public ?string $registeredEabKid = null;

    public function __construct(
        public AcmeProvider $provider,
        public string $name = 'ca',
        public string $email = 'ops@example.test',
        public ?string $profile = null,
        public ?string $preferredChain = null,
    ) {
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getEmail(): string
    {
        return $this->email;
    }

    public function getProfile(): ?string
    {
        return $this->profile;
    }

    public function getPreferredChain(): ?string
    {
        return $this->preferredChain;
    }

    public function getEncryptedKey(): ?string
    {
        return $this->encryptedKey;
    }

    public function getAccountUrl(): ?string
    {
        return $this->accountUrl;
    }

    public function isRegisteredAt(string $directoryUrl, ?string $eabKid): bool
    {
        return null !== $this->accountUrl && $this->registeredDirectoryUrl === $directoryUrl && $this->registeredEabKid === $eabKid;
    }
}
