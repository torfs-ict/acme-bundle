<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Testing;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\LetsEncrypt\LetsEncrypt;
use TorfsIct\Acme\Renewal\Store\AcmeAccount;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccount;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccountStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeProviders;

final class InMemoryAccountsTest extends TestCase
{
    public function testAnAccountKeepsItsSettings(): void
    {
        $account = new InMemoryAcmeAccount(LetsEncrypt::staging(), 'le', 'certs@example.test', 'shortlived');

        self::assertSame(['le', 'certs@example.test', 'shortlived'], [$account->getName(), $account->getEmail(), $account->getProfile()]);
        self::assertFalse($account->isRegisteredAt(LetsEncrypt::STAGING_DIRECTORY, null), 'not before it registered');
    }

    public function testTheStoreOnlyTakesItsOwnAccounts(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageMatches('/only stores .*InMemoryAcmeAccount/');
        new InMemoryAcmeAccountStore()->saveKey(self::createStub(AcmeAccount::class), 'key');
    }

    public function testTheProvidersOnlyKnowItsOwnAccounts(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageMatches('/only knows .*InMemoryAcmeAccount/');
        new InMemoryAcmeProviders()->providerFor(self::createStub(AcmeAccount::class));
    }
}
