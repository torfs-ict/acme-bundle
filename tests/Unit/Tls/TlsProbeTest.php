<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Tls;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Tests\Support\TempDir;
use TorfsIct\Acme\Tests\Support\TlsServer;
use TorfsIct\Acme\Tls\Certificate;
use TorfsIct\Acme\Tls\TlsProbe;

final class TlsProbeTest extends TestCase
{
    use TempDir;

    private TlsServer $server;
    private string $served;

    protected function setUp(): void
    {
        $this->createTempDir();
        [$this->served, $key] = TestCa::get()->issue(['tls.example.test']);
        $this->server = TlsServer::start($this->served, $key);
    }

    protected function tearDown(): void
    {
        $this->server->stop();
        $this->removeTempDir();
    }

    public function testVerifiesAgainstTheGivenCaFile(): void
    {
        file_put_contents($caFile = $this->tempDir.'/ca.pem', TestCa::get()->pem);

        $result = new TlsProbe(5.0, $caFile)->probe('tls.example.test', '127.0.0.1', $this->server->port);

        self::assertTrue($result->trusted);
        self::assertNull($result->error);
        self::assertSame('tls.example.test', $result->host);
        self::assertSame('127.0.0.1', $result->address);
        self::assertSame(Certificate::fromPem($this->served)->serial, $result->certificate?->serial);
    }

    public function testStillReadsACertificateThatDoesNotVerify(): void
    {
        $result = new TlsProbe(5.0)->probe('tls.example.test', '127.0.0.1', $this->server->port);

        self::assertFalse($result->trusted);
        self::assertSame(Certificate::fromPem($this->served)->serial, $result->certificate?->serial);
        self::assertStringStartsWith('127.0.0.1:'.$this->server->port.': ', (string) $result->error);
        self::assertStringContainsString('certificate verify failed', (string) $result->error);
    }

    public function testReportsTheNameMismatch(): void
    {
        file_put_contents($caFile = $this->tempDir.'/ca.pem', TestCa::get()->pem);

        $result = new TlsProbe(5.0, $caFile)->probe('other.example.test', '127.0.0.1', $this->server->port);

        self::assertFalse($result->trusted);
        self::assertNotNull($result->certificate);
        self::assertStringContainsString('other.example.test', (string) $result->error);
    }

    public function testReportsAConnectionFailure(): void
    {
        $port = TlsServer::closedPort();

        $result = new TlsProbe(5.0)->probe('127.0.0.1', port: $port);

        self::assertFalse($result->trusted);
        self::assertNull($result->certificate);
        self::assertSame('127.0.0.1', $result->address);
        self::assertStringStartsWith('127.0.0.1:'.$port.': ', (string) $result->error);
    }

    public function testConnectsToIpv6AddressesInBrackets(): void
    {
        $port = TlsServer::closedPort();

        $result = new TlsProbe(5.0)->probe('tls.example.test', '::1', $port);

        self::assertNull($result->certificate);
        self::assertSame('::1', $result->address);
        self::assertStringStartsWith('::1:'.$port.': ', (string) $result->error);
    }
}
