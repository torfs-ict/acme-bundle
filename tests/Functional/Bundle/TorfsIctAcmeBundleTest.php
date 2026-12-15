<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Functional\Bundle;

use Defuse\Crypto\Key;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use TorfsIct\Acme\Dns\CaaCheck;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\Renewal\AcmeAccountResolver;
use TorfsIct\Acme\Renewal\AcmeProviderLocator;
use TorfsIct\Acme\Renewal\ChallengeProviderList;
use TorfsIct\Acme\Renewal\ChallengeProviderLocator;
use TorfsIct\Acme\Renewal\ChallengeSolverFactory;
use TorfsIct\Acme\Renewal\Renewer;
use TorfsIct\Acme\Renewal\Store\AcmeAccountStore;
use TorfsIct\Acme\Renewal\Store\CertificateStore;
use TorfsIct\Acme\Renewal\TargetProvisioning;
use TorfsIct\Acme\Security\SecretCipher;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeAccountStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryAcmeProviders;
use TorfsIct\Acme\Testing\InMemory\InMemoryCertificateStore;
use TorfsIct\Acme\Testing\InMemory\InMemoryTargetProvisioning;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Tests\Support\TempDir;
use TorfsIct\Acme\Tls\CertificateProbe;
use TorfsIct\Acme\Tls\ChainCompleter;
use TorfsIct\Acme\Tls\ChainVerifier;
use TorfsIct\Acme\Tls\TlsProbe;

final class TorfsIctAcmeBundleTest extends TestCase
{
    use TempDir;

    private ?TestKernel $kernel = null;

    /** The exception handler before the kernel booted. */
    private mixed $exceptionHandler = null;

    protected function setUp(): void
    {
        $this->createTempDir();
        $this->exceptionHandler = self::currentExceptionHandler();
    }

    protected function tearDown(): void
    {
        $this->kernel?->shutdown();
        $this->removeTempDir();
        // Older FrameworkBundles leave the ErrorHandler's exception handler
        // installed after booting.
        for ($i = 0; $i < 10 && self::currentExceptionHandler() !== $this->exceptionHandler; ++$i) {
            restore_exception_handler();
        }
    }

    private static function currentExceptionHandler(): mixed
    {
        $handler = set_exception_handler(null);
        restore_exception_handler();

        return $handler;
    }

    public function testWiresTheClientsWithTheDefaults(): void
    {
        $container = $this->boot('defaults', ['encryption_key' => self::key()]);

        self::assertInstanceOf(TlsProbe::class, $container->get(CertificateProbe::class));
        self::assertInstanceOf(ChainCompleter::class, $container->get(ChainCompleter::class));
        self::assertInstanceOf(PropagationWaiter::class, $container->get(PropagationWaiter::class));
        self::assertInstanceOf(CaaCheck::class, $container->get(CaaCheck::class));
        self::assertInstanceOf(ForgeApis::class, $container->get(ForgeApis::class));
        $cipher = $container->get(SecretCipher::class);
        self::assertInstanceOf(SecretCipher::class, $cipher);
        self::assertSame('secret', $cipher->decrypt($cipher->encrypt('secret')));
        $verifier = $container->get(ChainVerifier::class);
        self::assertInstanceOf(ChainVerifier::class, $verifier);
        self::assertNotNull($verifier->problem(TestCa::get()->issue(['www.example.test'])[0]), 'the public roots don\'t include the test CA');
        self::assertFalse($container->has(Renewer::class), 'renewal is off unless enabled');
    }

    public function testChecksChainsAgainstTheConfiguredRoots(): void
    {
        $caFile = $this->tempDir.'/roots.pem';
        file_put_contents($caFile, TestCa::get()->pem);

        $verifier = $this->boot('ca_file', ['encryption_key' => self::key(), 'ca_file' => $caFile])->get(ChainVerifier::class);

        self::assertInstanceOf(ChainVerifier::class, $verifier);
        self::assertNull($verifier->problem(TestCa::get()->issue(['www.example.test'])[0]));
    }

    public function testNeedsTheEncryptionKey(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('"encryption_key"');
        $this->boot('no_key', []);
    }

    public function testWiresTheRenewerOnTheApplicationsStores(): void
    {
        $container = $this->boot('renewal', ['encryption_key' => self::key(), 'renewal' => ['enabled' => true]], static function (ServicesConfigurator $services): void {
            $services->set(CertificateStore::class, InMemoryCertificateStore::class);
            $services->set(AcmeAccountStore::class, InMemoryAcmeAccountStore::class);
            $services->set(AcmeProviderLocator::class, InMemoryAcmeProviders::class);
            $services->set(ChallengeProviderLocator::class, ChallengeProviderList::class);
            $services->set(TargetProvisioning::class, InMemoryTargetProvisioning::class);
        });

        self::assertInstanceOf(Renewer::class, $container->get(Renewer::class));
        self::assertTrue($container->has(AcmeAccountResolver::class));
        self::assertTrue($container->has(ChallengeSolverFactory::class));
    }

    /**
     * @param array<string, mixed>                        $config
     * @param (\Closure(ServicesConfigurator): void)|null $services
     */
    private function boot(string $name, array $config, ?\Closure $services = null): ContainerInterface
    {
        $this->kernel = new TestKernel($this->tempDir, $name, $config, $services);
        $this->kernel->boot();

        return $this->kernel->getContainer();
    }

    private static function key(): string
    {
        return Key::createNewRandomKey()->saveToAsciiSafeString();
    }
}
