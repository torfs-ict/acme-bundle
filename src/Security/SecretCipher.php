<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Security;

/**
 * Encrypts what storage must not hold in the clear: ACME account keys,
 * certificate private keys and the keys of pending orders.
 */
interface SecretCipher
{
    public function encrypt(#[\SensitiveParameter] string $plaintext): string;

    /**
     * @throws \RuntimeException when the ciphertext was tampered with or made with another key
     */
    public function decrypt(string $ciphertext): string;
}
