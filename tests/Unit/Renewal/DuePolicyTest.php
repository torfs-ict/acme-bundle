<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\RenewalInfo;
use TorfsIct\Acme\Renewal\DuePolicy;
use TorfsIct\Acme\Renewal\RenewBefore;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Tls\Certificate;

final class DuePolicyTest extends TestCase
{
    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function daysIntoA90DayCertificate(): iterable
    {
        yield 'fresh' => [1, false];
        yield 'just before two thirds' => [59, false];
        yield 'past two thirds' => [61, true];
        yield 'expired' => [91, true];
    }

    #[DataProvider('daysIntoA90DayCertificate')]
    public function testRenewsWithAThirdOfTheLifetimeLeft(int $daysIn, bool $due): void
    {
        $certificate = self::certificate(['www.example.test'], 90);
        $decision = new DuePolicy()->decide($certificate, ['www.example.test'], RenewBefore::default(), null, $certificate->notBefore->modify("+{$daysIn} days"));

        self::assertSame($due, $decision->due, $decision->reason);
        self::assertSame($certificate->notBefore->modify('+60 days')->format('Y-m-d'), $decision->renewAt?->format('Y-m-d'));
    }

    public function testDaysThresholdOverridesTheShare(): void
    {
        $certificate = self::certificate(['www.example.test'], 90);
        $renewBefore = RenewBefore::parse('10d');

        self::assertFalse(new DuePolicy()->decide($certificate, ['www.example.test'], $renewBefore, null, $certificate->notBefore->modify('+75 days'))->due);
        self::assertTrue(new DuePolicy()->decide($certificate, ['www.example.test'], $renewBefore, null, $certificate->notBefore->modify('+81 days'))->due);
    }

    public function testAriWindowWinsOverTheLifetimeRule(): void
    {
        $certificate = self::certificate(['www.example.test'], 90);
        $now = $certificate->notBefore->modify('+10 days');
        $policy = new DuePolicy();

        $early = new RenewalInfo($now->modify('-1 hour'), $now->modify('+1 day'));
        self::assertTrue($policy->decide($certificate, ['www.example.test'], RenewBefore::default(), $early, $now)->due, 'e.g. a revocation event');

        $late = new RenewalInfo($now->modify('+70 days'), $now->modify('+71 days'));
        self::assertFalse($policy->decide($certificate, ['www.example.test'], RenewBefore::default(), $late, $now->modify('+55 days'))->due);
    }

    public function testCarriesTheCasExplanationOfAnAriWindow(): void
    {
        $certificate = self::certificate(['www.example.test'], 90);
        $now = $certificate->notBefore->modify('+10 days');
        $incident = new RenewalInfo($now->modify('-1 hour'), $now->modify('+1 day'), 'https://ca.example.test/incident');

        $decision = new DuePolicy()->decide($certificate, ['www.example.test'], RenewBefore::default(), $incident, $now);

        self::assertTrue($decision->due);
        self::assertSame('https://ca.example.test/incident', $decision->explanationUrl);
        self::assertNull(new DuePolicy()->decide($certificate, ['www.example.test'], RenewBefore::default(), null, $now)->explanationUrl);
    }

    public function testIgnoresAnAriWindowThatOpensAfterExpiry(): void
    {
        $certificate = self::certificate(['www.example.test'], 90);
        $now = $certificate->notBefore->modify('+70 days');
        $bogus = new RenewalInfo($certificate->notAfter->modify('+1 day'), $certificate->notAfter->modify('+2 days'));

        self::assertTrue(new DuePolicy()->decide($certificate, ['www.example.test'], RenewBefore::default(), $bogus, $now)->due);
    }

    public function testRenewsWhenADomainWasAdded(): void
    {
        $certificate = self::certificate(['www.example.test'], 90);
        $decision = new DuePolicy()->decide($certificate, ['www.example.test', 'example.test'], RenewBefore::default(), null, $certificate->notBefore->modify('+1 day'));

        self::assertTrue($decision->due);
        self::assertStringContainsString('example.test', $decision->reason);
    }

    public function testIssuesWhenThereIsNoCertificate(): void
    {
        self::assertTrue(new DuePolicy()->decide(null, ['www.example.test'], RenewBefore::default(), null, new \DateTimeImmutable())->due);
    }

    /**
     * @param non-empty-list<string> $domains
     */
    private static function certificate(array $domains, int $days): Certificate
    {
        return Certificate::fromPem(TestCa::get()->issue($domains, $days)[0]);
    }
}
