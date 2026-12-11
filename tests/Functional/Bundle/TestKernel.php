<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Functional\Bundle;

use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use Symfony\Component\HttpKernel\Kernel;
use TorfsIct\Acme\TorfsIctAcmeBundle;

/**
 * FrameworkBundle and this bundle, configured per test; the bundle's
 * services are public so the test can look at them.
 */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param string                                      $directory where the container is cached
     * @param array<string, mixed>                        $config    torfs_ict_acme's configuration
     * @param (\Closure(ServicesConfigurator): void)|null $services  what the application provides
     */
    public function __construct(
        private readonly string $directory,
        string $environment,
        private readonly array $config,
        private readonly ?\Closure $services = null,
    ) {
        parent::__construct($environment, false);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new TorfsIctAcmeBundle();
    }

    public function getProjectDir(): string
    {
        return $this->getCacheDir();
    }

    public function getCacheDir(): string
    {
        return $this->directory.'/'.$this->environment;
    }

    public function getLogDir(): string
    {
        return $this->getCacheDir();
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', ['test' => true, 'secret' => 'test', 'http_client' => ['enabled' => true]]);
        $container->extension('torfs_ict_acme', $this->config);
        if (null !== $this->services) {
            ($this->services)($container->services());
        }
    }

    protected function build(ContainerBuilder $container): void
    {
        $container->addCompilerPass(new PublicBundleServices(), PassConfig::TYPE_BEFORE_OPTIMIZATION);
    }
}
