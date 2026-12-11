<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\CertId;

final class CertIdTest extends TestCase
{
    public function testMatchesTheRfc9773Example(): void
    {
        // RFC 9773 §4.1: AKI keyIdentifier 69:88:5B:6B:..., serial 0x0087654321.
        self::assertSame(
            'aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE',
            CertId::fromHex('69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4', '87654321'),
        );
    }

    public function testKeepsSerialsWithoutTheHighBitAsTheyAre(): void
    {
        self::assertSame('AQ.ASM', CertId::fromHex('01', '0123'));
    }

    public function testEncodesAZeroSerialAsASingleZeroByte(): void
    {
        self::assertSame('AQ.AA', CertId::fromHex('01', '0000'));
    }

    public function testPadsOddLengthHex(): void
    {
        self::assertSame('AQ.AQ', CertId::fromHex('1', '1'));
    }

    public function testRejectsNonHexInput(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        CertId::fromHex('zz', '01');
    }
}
