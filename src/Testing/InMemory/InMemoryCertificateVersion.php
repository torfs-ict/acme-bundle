<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\Renewal\Store\CertificateVersion;
use TorfsIct\Acme\Renewal\Store\NewVersion;

/**
 * A stored version, kept in memory.
 */
final class InMemoryCertificateVersion implements CertificateVersion
{
    public function __construct(
        public readonly string $serial,
        public readonly \DateTimeImmutable $notBefore,
        public readonly \DateTimeImmutable $notAfter,
        public string $chainPem,
        public readonly string $encryptedKey,
        public readonly \DateTimeImmutable $issuedAt,
        public ?string $chainProblem = null,
    ) {
    }

    public static function from(NewVersion $version): self
    {
        return new self($version->serial, $version->notBefore, $version->notAfter, $version->chainPem, $version->encryptedKey, $version->issuedAt, $version->chainProblem);
    }

    public function getSerial(): string
    {
        return $this->serial;
    }

    public function getNotBefore(): \DateTimeImmutable
    {
        return $this->notBefore;
    }

    public function getNotAfter(): \DateTimeImmutable
    {
        return $this->notAfter;
    }

    public function getChainPem(): string
    {
        return $this->chainPem;
    }

    public function getEncryptedKey(): string
    {
        return $this->encryptedKey;
    }

    public function getIssuedAt(): \DateTimeImmutable
    {
        return $this->issuedAt;
    }

    public function getChainProblem(): ?string
    {
        return $this->chainProblem;
    }
}
