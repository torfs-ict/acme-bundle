<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\ChallengeProvider;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\ChallengeProvider\ManagedDnsZone;
use TorfsIct\Acme\Cloudflare\Cloudflare;
use TorfsIct\Acme\Testing\FakeCloudflareApi;

final class ManagedDnsZoneTest extends TestCase
{
    public function testReadsAndWritesRecordsInItsZone(): void
    {
        $api = new FakeCloudflareApi(['example.test']);
        $zone = new ManagedDnsZone('example.test', 'Cloudflare (production)', new Cloudflare($api));

        $created = $zone->putRecord('CNAME', '_validation.example.test', 'abc.ca.example', 3600);
        $zone->putRecord('CNAME', '_validation.example.test', 'def.ca.example', 3600, $created);

        self::assertSame('Cloudflare (production)', $zone->managedBy);
        self::assertSame('def.ca.example', $zone->records('CNAME', '_validation.example.test')[0]->value);
        self::assertSame(['create CNAME _validation.example.test abc.ca.example', 'update CNAME _validation.example.test def.ca.example'], $api->calls);
    }
}
