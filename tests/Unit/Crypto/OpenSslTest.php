<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Crypto;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;

final class OpenSslTest extends TestCase
{
    /**
     * @return iterable<string, array{KeyType, int, int}>
     */
    public static function keyTypes(): iterable
    {
        yield 'rsa-2048' => [KeyType::Rsa2048, \OPENSSL_KEYTYPE_RSA, 2048];
        yield 'rsa-3072' => [KeyType::Rsa3072, \OPENSSL_KEYTYPE_RSA, 3072];
        yield 'rsa-4096' => [KeyType::Rsa4096, \OPENSSL_KEYTYPE_RSA, 4096];
        yield 'ec-256' => [KeyType::Ec256, \OPENSSL_KEYTYPE_EC, 256];
        yield 'ec-384' => [KeyType::Ec384, \OPENSSL_KEYTYPE_EC, 384];
    }

    #[DataProvider('keyTypes')]
    public function testGeneratesExportsAndLoadsKeys(KeyType $type, int $opensslType, int $bits): void
    {
        $pem = OpenSsl::exportKey(OpenSsl::generateKey($type));
        $details = openssl_pkey_get_details(OpenSsl::loadKey($pem));

        self::assertStringStartsWith('-----BEGIN PRIVATE KEY-----', $pem);
        self::assertIsArray($details);
        self::assertSame($opensslType, $details['type']);
        self::assertSame($bits, $details['bits']);
    }

    public function testRejectsAnInvalidKey(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Could not read the private key: ');
        OpenSsl::loadKey('not a key');
    }

    public function testCreatesACsrForTheFirstDomain(): void
    {
        $key = OpenSsl::generateKey(KeyType::Ec256);

        $der = OpenSsl::createCsr($key, ['www.example.test', 'example.test']);

        $pem = "-----BEGIN CERTIFICATE REQUEST-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END CERTIFICATE REQUEST-----\n";
        self::assertSame(['CN' => 'www.example.test'], openssl_csr_get_subject($pem));
        $publicKey = openssl_csr_get_public_key($pem);
        self::assertNotFalse($publicKey);
        self::assertSame(openssl_pkey_get_details($key)['key'] ?? null, openssl_pkey_get_details($publicKey)['key'] ?? null);
        self::assertSame($der, OpenSsl::pemToDer($pem));
    }

    public function testFailsToCreateACsrForAnUnusableDomain(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Could not create a CSR: ');
        OpenSsl::createCsr(OpenSsl::generateKey(KeyType::Ec256), ["example.test\nbroken"]);
    }

    public function testRejectsInvalidPem(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid PEM data.');
        OpenSsl::pemToDer("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----");
    }

    public function testRejectsEmptyPem(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        OpenSsl::pemToDer("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----");
    }

    public function testDrainsTheOpenSslErrorQueue(): void
    {
        self::assertFalse(@openssl_pkey_get_private('not a key'));

        self::assertNotSame('unknown OpenSSL error', OpenSsl::lastError());
        self::assertSame('unknown OpenSSL error', OpenSsl::lastError());
    }
}
