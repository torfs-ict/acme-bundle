<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;
use TorfsIct\Acme\Renewal\Store\CertificateVersion;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;

/**
 * A managed certificate kept in memory, with every version stored for it.
 * Its fields are public so a test can set up any situation; the renewer
 * changes them through InMemoryCertificateStore.
 */
final class InMemoryCertificate implements ManagedCertificate
{
    public ?CertificateVersion $current = null;

    /** @var list<CertificateVersion> */
    public array $versions = [];

    public ?string $pendingOrderUrl = null;
    public ?string $pendingOrderKey = null;
    public ?\DateTimeImmutable $pendingSince = null;
    public ?\DateTimeImmutable $orderNotBefore = null;

    /**
     * @param non-empty-list<string>      $domains
     * @param list<InMemoryInstallTarget> $targets
     */
    public function __construct(
        public string $name,
        public AcmeAccount $account,
        public array $domains,
        public KeyType $keyType = KeyType::Ec256,
        public array $targets = [],
        public string $renewBefore = '33%',
    ) {
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getDomains(): array
    {
        return $this->domains;
    }

    public function getKeyType(): KeyType
    {
        return $this->keyType;
    }

    public function getRenewBefore(): string
    {
        return $this->renewBefore;
    }

    public function getAccount(): AcmeAccount
    {
        return $this->account;
    }

    public function getCurrent(): ?CertificateVersion
    {
        return $this->current;
    }

    public function getPendingOrderUrl(): ?string
    {
        return $this->pendingOrderUrl;
    }

    public function getPendingOrderKey(): ?string
    {
        return $this->pendingOrderKey;
    }

    public function getPendingSince(): ?\DateTimeImmutable
    {
        return $this->pendingSince;
    }

    public function getOrderNotBefore(): ?\DateTimeImmutable
    {
        return $this->orderNotBefore;
    }

    public function getTargets(): array
    {
        return $this->targets;
    }
}
