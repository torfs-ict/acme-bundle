<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Tls;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\CertId;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Tls\Certificate;

final class CertificateTest extends TestCase
{
    public function testReadsTheLeafOfAChain(): void
    {
        [$leaf] = TestCa::get()->issue(['www.example.test', 'example.test'], 30, 0xABCDEF);

        $certificate = Certificate::fromPem($leaf.TestCa::get()->pem);

        self::assertSame($leaf, $certificate->pem);
        self::assertSame('ABCDEF', $certificate->serial);
        self::assertSame(['www.example.test', 'example.test'], $certificate->domains);
        self::assertSame('www.example.test', $certificate->subject);
        self::assertSame('Test CA', $certificate->issuer);
        self::assertSame(30 * 86400, $certificate->lifetimeSeconds());
        self::assertNotNull($certificate->authorityKeyId);
        self::assertSame(CertId::fromHex($certificate->authorityKeyId, 'ABCDEF'), $certificate->certId());
    }

    public function testHasNoCertIdWithoutAnAuthorityKeyIdentifier(): void
    {
        $certificate = Certificate::fromPem(TestCa::get()->pem);

        self::assertNull($certificate->authorityKeyId);
        self::assertNull($certificate->certId());
        self::assertSame([], $certificate->domains);
    }

    public function testNamesSubjectsByCommonNameAndOrganisation(): void
    {
        self::assertSame('a.example.test (Example Ltd)', self::subject(['commonName' => ['a.example.test', 'b.example.test'], 'organizationName' => 'Example Ltd']));
        self::assertSame('Example Ltd', self::subject(['organizationName' => 'Example Ltd']));
        self::assertSame('unknown', self::subject(['countryName' => 'BE']));
    }

    public function testRejectsDataWithoutACertificate(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('No certificate found in the PEM data.');
        Certificate::fromPem('not a certificate');
    }

    public function testRejectsAnUnparsableCertificate(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Could not parse the certificate.');
        Certificate::fromPem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    }

    public function testSplitsAChainInOrder(): void
    {
        [$leaf] = TestCa::get()->issue(['example.test']);

        self::assertSame([$leaf, TestCa::get()->pem], Certificate::splitChain($leaf."\n".TestCa::get()->pem));
        self::assertSame([], Certificate::splitChain(''));
    }

    public function testCountsTheTimeLeft(): void
    {
        $certificate = self::certificate(['example.test']);
        $now = new \DateTimeImmutable('2026-01-11T00:00:00Z');

        self::assertSame(20 * 86400, $certificate->remainingSeconds($now));
        self::assertSame(20.0, $certificate->remainingDays($now));
        self::assertFalse($certificate->isExpired($now));
        self::assertTrue($certificate->isExpired(new \DateTimeImmutable('2026-01-31T00:00:00Z')));
    }

    public function testCoversExactAndWildcardNames(): void
    {
        $certificate = self::certificate(['Example.test', '*.example.test']);

        self::assertTrue($certificate->covers('example.TEST'));
        self::assertTrue($certificate->covers('www.example.test'));
        self::assertFalse($certificate->covers('a.www.example.test'));
        self::assertFalse($certificate->covers('example.other'));
        self::assertFalse($certificate->covers('localhost'));
    }

    /**
     * @param array<string, string|list<string>> $subject
     */
    private static function subject(array $subject): string
    {
        return Certificate::fromPem(TestCa::get()->issueWithSubject($subject, ['example.test']))->subject;
    }

    /**
     * @param list<string> $domains
     */
    private static function certificate(array $domains): Certificate
    {
        return new Certificate('', '01', new \DateTimeImmutable('2026-01-01T00:00:00Z'), new \DateTimeImmutable('2026-01-31T00:00:00Z'), 'example.test', 'Test CA', $domains, null);
    }
}
