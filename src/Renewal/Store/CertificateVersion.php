<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

/**
 * One certificate the CA issued for a managed certificate, with its key.
 */
interface CertificateVersion
{
    public function getSerial(): string;

    public function getNotBefore(): \DateTimeImmutable;

    public function getNotAfter(): \DateTimeImmutable;

    /**
     * The chain as installed: leaf first.
     */
    public function getChainPem(): string;

    /**
     * The private key's PEM, encrypted with the SecretCipher.
     */
    public function getEncryptedKey(): string;

    public function getIssuedAt(): \DateTimeImmutable;

    /**
     * Why the chain doesn't verify, when it didn't at issue time; null when it does.
     */
    public function getChainProblem(): ?string;
}
