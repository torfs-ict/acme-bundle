<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Tls;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Tls\ChainVerifier;

final class ChainVerifierTest extends TestCase
{
    public function testAcceptsAChainThatLeadsToATrustedRoot(): void
    {
        [$leaf] = TestCa::get()->issue(['www.example.test']);

        self::assertNull(TestCa::get()->chainVerifier()->problem($leaf.TestCa::get()->pem));
        self::assertNull(TestCa::get()->chainVerifier()->problem($leaf), 'the root itself may come from the trusted roots');
    }

    public function testRejectsAChainThatDoesNotLeadToATrustedRoot(): void
    {
        [$leaf] = TestCa::get()->issue(['www.example.test']);

        self::assertSame(
            'the chain doesn\'t lead to a trusted root (the leaf is issued by "Test CA"): it is incomplete, or the CA isn\'t publicly trusted',
            new ChainVerifier()->problem($leaf.TestCa::get()->pem),
        );
    }

    public function testRejectsAnEmptyChain(): void
    {
        self::assertSame('the chain holds no certificate', TestCa::get()->chainVerifier()->problem(''));
    }
}
