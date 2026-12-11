<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Security;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;

/**
 * Authenticated encryption with defuse/php-encryption, under a key in its
 * ASCII-safe format (generate one with vendor/bin/generate-defuse-key). Keep
 * the key in the environment, never next to the database or its backups.
 *
 * The key is only loaded on first use, so a container without one still
 * boots for whatever doesn't need it.
 */
final class DefuseSecretCipher implements SecretCipher
{
    private ?Key $key = null;

    public function __construct(
        #[\SensitiveParameter]
        private readonly string $asciiSafeKey,
    ) {
    }

    public function encrypt(#[\SensitiveParameter] string $plaintext): string
    {
        return Crypto::encrypt($plaintext, $this->key());
    }

    public function decrypt(string $ciphertext): string
    {
        return Crypto::decrypt($ciphertext, $this->key());
    }

    /**
     * An array as one ciphertext, e.g. a provisioner's TargetState; null for
     * an empty one.
     *
     * @param array<array-key, mixed> $values
     */
    public function encryptArray(#[\SensitiveParameter] array $values): ?string
    {
        return [] === $values ? null : $this->encrypt(json_encode($values, \JSON_THROW_ON_ERROR));
    }

    /**
     * @return array<array-key, mixed>
     */
    public function decryptArray(?string $ciphertext): array
    {
        if (null === $ciphertext) {
            return [];
        }
        $values = json_decode($this->decrypt($ciphertext), true, flags: \JSON_THROW_ON_ERROR);

        return \is_array($values) ? $values : [];
    }

    private function key(): Key
    {
        if ('' === $this->asciiSafeKey) {
            throw new \RuntimeException('No encryption key is configured: generate one with `vendor/bin/generate-defuse-key`.');
        }

        return $this->key ??= Key::loadFromAsciiSafeString($this->asciiSafeKey);
    }
}
