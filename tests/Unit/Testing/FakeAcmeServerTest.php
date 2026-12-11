<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Testing;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\Base64Url;
use TorfsIct\Acme\Testing\FakeAcmeServer;

final class FakeAcmeServerTest extends TestCase
{
    public function testRefusesAnAccountWithoutEabWhenItRequiresOne(): void
    {
        // The real client refuses before it asks; a client that doesn't still gets the CA's answer.
        $server = new FakeAcmeServer();
        $payload = Base64Url::encode(json_encode(['termsOfServiceAgreed' => true], \JSON_THROW_ON_ERROR));

        $response = $server->client()->request('POST', '/new-account', ['body' => json_encode(['payload' => $payload], \JSON_THROW_ON_ERROR)]);

        self::assertSame(400, $response->getStatusCode());
        self::assertStringContainsString('externalAccountRequired', $response->getContent(false));
        self::assertSame(0, $server->accountsCreated);
    }
}
