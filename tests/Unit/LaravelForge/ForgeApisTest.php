<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\LaravelForge;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use TorfsIct\Acme\Acme\IssuedCertificate;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\LaravelForge\ForgeApiVersion;
use TorfsIct\Acme\LaravelForge\ForgeCredentials;
use TorfsIct\Acme\LaravelForge\ForgeLegacyClient;
use TorfsIct\Acme\LaravelForge\ForgeOrganizationClient;
use TorfsIct\Acme\LaravelForge\ForgeTarget;
use TorfsIct\Acme\Provisioner\InstallContext;
use TorfsIct\Acme\Provisioner\TargetState;
use TorfsIct\Acme\Testing\FakeForgeApi;
use TorfsIct\Acme\Testing\TestCa;

final class ForgeApisTest extends TestCase
{
    public function testBuildsTheClientForTheApi(): void
    {
        $apis = new ForgeApis(new FakeForgeApi()->client());

        self::assertInstanceOf(ForgeOrganizationClient::class, $apis->for(new ForgeCredentials('token', 'acme')));
        self::assertInstanceOf(ForgeLegacyClient::class, $apis->for(new ForgeCredentials('token'), ForgeApiVersion::Legacy));
    }

    public function testTheOrganizationApiNeedsTheOrganization(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The Forge organization API needs the organization.');
        new ForgeApis(new FakeForgeApi()->client())->for(new ForgeCredentials('token'));
    }

    public function testBuildsAProvisionerThroughTheApiTheTargetNames(): void
    {
        $forge = new FakeForgeApi();
        $apis = new ForgeApis($forge->client(), new MockClock());
        [$chain, $key] = TestCa::get()->issue(['www.example.test']);
        $context = new InstallContext(['www.example.test'], new TargetState());

        $apis->provisioner($forge->credentials(), new ForgeTarget(1, 10, api: ForgeApiVersion::Legacy))->install($context, new IssuedCertificate($chain, $key));

        self::assertSame($chain, $forge->activeSiteChain());
        self::assertSame('POST /v1/servers/1/sites/10/certificates', $forge->requests[0]);
    }
}
