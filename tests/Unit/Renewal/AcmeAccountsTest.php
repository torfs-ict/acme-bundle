<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use Defuse\Crypto\Key;
use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\AcmeProvider\AcmeProvider;
use TorfsIct\Acme\AcmeProvider\AcmeProviderException;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\GenericAcme\GenericAcme;
use TorfsIct\Acme\Renewal\AcmeAccounts;
use TorfsIct\Acme\Security\DefuseSecretCipher;
use TorfsIct\Acme\Testing\FakeAcmeServer;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccount;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccountStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeProviders;
use TorfsIct\Acme\Tests\Support\Base64UrlSecret;

final class AcmeAccountsTest extends TestCase
{
    private FakeAcmeServer $acme;
    private InMemoryAcmeAccount $account;
    private InMemoryAcmeAccountStore $store;
    private DefuseSecretCipher $cipher;

    protected function setUp(): void
    {
        $this->acme = new FakeAcmeServer();
        $this->account = new InMemoryAcmeAccount($this->provider('kid-1'));
        $this->store = new InMemoryAcmeAccountStore();
        $this->cipher = new DefuseSecretCipher(Key::createNewRandomKey()->saveToAsciiSafeString());
    }

    public function testRegistersOnceAndReusesTheAccount(): void
    {
        $this->accounts()->client($this->account);
        $url = $this->account->getAccountUrl();

        $accounts = $this->accounts();
        $client = $accounts->client($this->account);

        self::assertSame(FakeAcmeServer::BASE.'/account/1', $url);
        self::assertSame(1, $this->acme->accountsCreated);
        self::assertSame($client, $accounts->client($this->account), 'one client per account and run');
        self::assertSame($client, $accounts->directoryClient($this->account), 'the bound client also answers directory lookups');
        self::assertStringContainsString('PRIVATE KEY', $this->cipher->decrypt((string) $this->account->getEncryptedKey()));
        self::assertSame(['saveKey ca', 'markRegistered ca '.FakeAcmeServer::BASE.'/account/1'], $this->store->journal);
    }

    public function testRegistersAgainWhenTheEabCredentialsChange(): void
    {
        $this->accounts()->client($this->account);
        $this->account->provider = $this->provider('kid-2');

        $this->accounts()->client($this->account);

        self::assertSame(2, $this->acme->accountsCreated);
        self::assertTrue($this->account->isRegisteredAt($this->acme->directoryUrl(), 'kid-2'));
    }

    public function testRegistersAgainAtAnotherDirectory(): void
    {
        $this->accounts()->client($this->account);
        $this->account->registeredDirectoryUrl = 'https://old-ca.test/directory';

        $this->accounts()->client($this->account);

        self::assertSame(2, $this->acme->accountsCreated);
    }

    public function testADirectoryClientNeverRegisters(): void
    {
        $this->accounts()->directoryClient($this->account)->renewalInfo('aaa.bbb');

        self::assertSame(0, $this->acme->accountsCreated);
        self::assertSame([], $this->store->journal);
    }

    public function testKeepsTheKeyWhenTheProviderHasNoCredentialsYet(): void
    {
        $this->account->provider = new class implements AcmeProvider {
            public function directoryUrl(): string
            {
                return 'https://ca.test/directory';
            }

            public function externalAccountBinding(): ?ExternalAccountBinding
            {
                throw new AcmeProviderException('Prepare the account first: there are no EAB credentials yet.');
            }
        };

        try {
            $this->accounts()->client($this->account);
            self::fail('Expected an AcmeProviderException.');
        } catch (AcmeProviderException $e) {
            self::assertSame('Prepare the account first: there are no EAB credentials yet.', $e->getMessage());
        }
        self::assertSame(['saveKey ca'], $this->store->journal, 'the next try uses the same key');
    }

    private function accounts(): AcmeAccounts
    {
        return new AcmeAccounts($this->acme->client(), new InMemoryAcmeProviders(), $this->store, $this->cipher);
    }

    private function provider(string $kid): GenericAcme
    {
        return new GenericAcme($this->acme->directoryUrl(), new ExternalAccountBinding($kid, Base64UrlSecret::VALUE));
    }
}
