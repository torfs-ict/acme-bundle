<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Support;

use Defuse\Crypto\Key;
use Symfony\Component\Clock\ClockInterface;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\ChallengeProvider\ChallengeProvider;
use TorfsIct\Acme\Dns\CaaCheck;
use TorfsIct\Acme\Dns\DohResolver;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\GenericAcme\GenericAcme;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\LaravelForge\ForgeTarget;
use TorfsIct\Acme\Renewal\AcmeAccounts;
use TorfsIct\Acme\Renewal\ChallengeProviderList;
use TorfsIct\Acme\Renewal\DefaultChallengeSolverFactory;
use TorfsIct\Acme\Renewal\Renewer;
use TorfsIct\Acme\Security\DefuseSecretCipher;
use TorfsIct\Acme\Testing\FakeAcmeServer;
use TorfsIct\Acme\Testing\FakeForgeApi;
use TorfsIct\Acme\Testing\FakeProbe;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccount;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccountStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeProviders;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificate;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificateStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryInstallTarget;
use TorfsIct\Acme\Testing\InMemory\InMemoryTargetProvisioning;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Tls\ChainCompleter;
use TorfsIct\Acme\Tls\ChainVerifier;

/**
 * A certificate for www.example.test and example.test on an account at the
 * fake CA (with EAB), installed through the fake Forge on server 1, site 10:
 * the whole engine, on in-memory stores.
 */
trait RenewalWorld
{
    protected const int FORGE_DOMAIN = 100;

    protected FakeAcmeServer $acme;
    protected FakeForgeApi $forge;
    protected MockClock $clock;
    protected DefuseSecretCipher $cipher;
    protected InMemoryAcmeAccountStore $accountStore;
    protected InMemoryCertificateStore $store;
    protected InMemoryAcmeAccount $account;
    protected InMemoryCertificate $certificate;
    protected InMemoryInstallTarget $target;

    /** What the Forge server serves instead of its active certificate, e.g. while nginx hasn't reloaded. */
    protected ?string $staleChain = null;

    /** @var list<ChallengeProvider> the DNS that dns-01 challenges are answered in */
    protected array $challengeProviders = [];

    /** Public DNS, as the propagation waiter sees it. */
    protected MockHttpClient $publicDns;

    /** Where a chain's missing issuers are fetched from (AIA "CA Issuers" URLs). */
    protected MockHttpClient $caIssuers;

    private static ?string $encryptionKey = null;

    protected function setUpRenewalWorld(): void
    {
        $this->acme = new FakeAcmeServer();
        $this->forge = new FakeForgeApi([self::FORGE_DOMAIN => 'www.example.test']);
        $this->clock = new MockClock(new \DateTimeImmutable());
        self::$encryptionKey ??= Key::createNewRandomKey()->saveToAsciiSafeString();
        $this->cipher = new DefuseSecretCipher(self::$encryptionKey);
        $this->accountStore = new InMemoryAcmeAccountStore();
        $this->store = new InMemoryCertificateStore();
        $this->publicDns = new MockHttpClient(static fn (): MockResponse => new MockResponse('{"Status":0,"Answer":[]}'));
        $this->caIssuers = new MockHttpClient(static fn (): MockResponse => new MockResponse('', ['http_code' => 404]));

        $this->account = new InMemoryAcmeAccount(new GenericAcme($this->acme->directoryUrl(), new ExternalAccountBinding('kid-1', Base64UrlSecret::VALUE)));
        $this->target = new InMemoryInstallTarget(
            new ForgeApis($this->forge->client(), $this->clock)->provisioner($this->forge->credentials(), new ForgeTarget(1, FakeForgeApi::SITE)),
            'target 1 (Forge)',
        );
        $this->certificate = new InMemoryCertificate('site', $this->account, ['www.example.test', 'example.test'], targets: [$this->target]);
    }

    /**
     * @param ChainVerifier|null $chainVerifier what issued and served chains must lead to; default: the test CA
     */
    protected function renewer(?ChainVerifier $chainVerifier = null): Renewer
    {
        // Served chains are trusted unless the test names what they must lead to.
        $probe = new FakeProbe(fn (string $host, ?string $address): ?string => FakeForgeApi::SERVER_ADDRESS === $address ? $this->staleChain ?? $this->forge->activeChain(self::FORGE_DOMAIN) ?? $this->forge->activeSiteChain() : null, $chainVerifier);

        return new Renewer(
            $this->store,
            new AcmeAccounts($this->acmeHttp(), new InMemoryAcmeProviders(), $this->accountStore, $this->cipher),
            new DefaultChallengeSolverFactory(new ChallengeProviderList(...$this->challengeProviders), $this->propagationWaiter()),
            new CaaCheck(new DohResolver($this->publicDns)),
            new InMemoryTargetProvisioning(),
            $probe,
            new ChainCompleter($this->caIssuers, $chainVerifier ?? TestCa::get()->chainVerifier()),
            $this->cipher,
            $this->renewalClock(),
        );
    }

    /**
     * Where the account's requests go: the fake CA, unless a test talks to a real one.
     */
    protected function acmeHttp(): HttpClientInterface
    {
        return $this->acme->client();
    }

    /**
     * The renewal's clock: mocked, so waiting on the CA or DNS takes no time.
     */
    protected function renewalClock(): ClockInterface
    {
        return $this->clock;
    }

    protected function propagationWaiter(): PropagationWaiter
    {
        return new PropagationWaiter(new DohResolver($this->publicDns), $this->renewalClock());
    }
}
