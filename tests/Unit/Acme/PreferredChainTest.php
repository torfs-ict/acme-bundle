<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\PreferredChain;
use TorfsIct\Acme\Testing\TestCaHierarchy;

final class PreferredChainTest extends TestCase
{
    public function testMatchesTheTopCertificatesIssuerOrSubject(): void
    {
        $ca = TestCaHierarchy::get();
        $toIntermediate = $ca->issue(['www.example.test'])[0].$ca->intermediatePem;

        self::assertTrue(PreferredChain::matches($toIntermediate, 'Hierarchy Root'), 'issued by the root');
        self::assertTrue(PreferredChain::matches($toIntermediate, ' hierarchy intermediate '), 'is the intermediate, case and spaces aside');
        self::assertTrue(PreferredChain::matches($toIntermediate.$ca->rootPem, 'Hierarchy Root'), 'ends at the root itself');
        self::assertFalse(PreferredChain::matches($toIntermediate, 'ISRG Root X1'));
        self::assertFalse(PreferredChain::matches('', 'Hierarchy Root'));
    }
}
