<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Security;

use Defuse\Crypto\Exception\WrongKeyOrModifiedCiphertextException;
use Defuse\Crypto\Key;
use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Security\DefuseSecretCipher;

final class DefuseSecretCipherTest extends TestCase
{
    /** A throwaway key, and what defuse made of a secret under it: ciphertexts stored before must stay readable. */
    private const string KEY = 'def00000c0c8af0eea24198f087b878d03dfee86295eaecb300cfc247fd0e053c69222b54a770573f9da05ec1f5785ad99cfbf42a185cadb754a4124314b60a5a74322b7';
    private const string STORED = 'def50200965808aa3eb4665913ef6a0e0e10169e4922ba20764897bad8d7bdf24861939fc213f4f69e205c4d578b3738cfbad3d880588e4730c458fa4476b225546e4b3f39e9543da221f653e232f9431e07d1e81e11525a6f230610af241fb94af4e23deba104bcc3ce37e81d133a72f6deee59639745495aa667910faaa66a55';

    public function testRoundTripsStringsAndArrays(): void
    {
        $cipher = new DefuseSecretCipher(Key::createNewRandomKey()->saveToAsciiSafeString());

        $encrypted = $cipher->encrypt('forge-token');
        self::assertStringNotContainsString('forge-token', $encrypted);
        self::assertSame('forge-token', $cipher->decrypt($encrypted));

        self::assertSame(['token' => 't', 'n' => 1], $cipher->decryptArray($cipher->encryptArray(['token' => 't', 'n' => 1])));
        self::assertNull($cipher->encryptArray([]));
        self::assertSame([], $cipher->decryptArray(null));
        self::assertSame([], $cipher->decryptArray($cipher->encrypt('"not an array"')));
    }

    public function testReadsWhatWasEncryptedBefore(): void
    {
        self::assertSame('-----BEGIN PRIVATE KEY----- pending order key', new DefuseSecretCipher(self::KEY)->decrypt(self::STORED));
    }

    public function testRefusesAnotherKeysCiphertext(): void
    {
        $this->expectException(WrongKeyOrModifiedCiphertextException::class);
        new DefuseSecretCipher(Key::createNewRandomKey()->saveToAsciiSafeString())->decrypt(self::STORED);
    }

    public function testNeedsAKey(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('No encryption key is configured: generate one with `vendor/bin/generate-defuse-key`.');

        new DefuseSecretCipher('')->encrypt('x');
    }
}
