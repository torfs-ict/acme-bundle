<?php

declare(strict_types=1);

namespace TorfsIct\Acme;

use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use TorfsIct\Acme\Dns\CaaCheck;
use TorfsIct\Acme\Dns\DohResolver;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\Renewal\AcmeAccountResolver;
use TorfsIct\Acme\Renewal\AcmeAccounts;
use TorfsIct\Acme\Renewal\AcmeProviderLocator;
use TorfsIct\Acme\Renewal\ChallengeProviderLocator;
use TorfsIct\Acme\Renewal\ChallengeSolverFactory;
use TorfsIct\Acme\Renewal\DefaultChallengeSolverFactory;
use TorfsIct\Acme\Renewal\Renewer;
use TorfsIct\Acme\Renewal\Store\AcmeAccountStore;
use TorfsIct\Acme\Renewal\Store\CertificateStore;
use TorfsIct\Acme\Renewal\TargetProvisioning;
use TorfsIct\Acme\Security\DefuseSecretCipher;
use TorfsIct\Acme\Security\SecretCipher;
use TorfsIct\Acme\Tls\CertificateProbe;
use TorfsIct\Acme\Tls\ChainCompleter;
use TorfsIct\Acme\Tls\ChainVerifier;
use TorfsIct\Acme\Tls\TlsProbe;

/**
 * Wires the clients every application needs, and with renewal.enabled the
 * renewal engine: the application then provides CertificateStore,
 * AcmeAccountStore, AcmeProviderLocator, ChallengeProviderLocator and
 * TargetProvisioning as services (or aliases) under those interface names.
 */
final class TorfsIctAcmeBundle extends AbstractBundle
{
    protected string $extensionAlias = 'torfs_ict_acme';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('http_client')->defaultValue('http_client')->cannotBeEmpty()->info('The service id of the HTTP client for ACME, DNS and vendor APIs.')->end()
                ->scalarNode('clock')->defaultValue('clock')->cannotBeEmpty()->info('The service id of the clock.')->end()
                ->scalarNode('encryption_key')->isRequired()->info('The defuse key that private keys and provider state are encrypted with, e.g. %env(APP_ENCRYPTION_KEY)%; generate one with vendor/bin/generate-defuse-key.')->end()
                ->scalarNode('ca_file')->defaultNull()->info('The roots chains must lead to, as a PEM file; default: composer/ca-bundle\'s Mozilla roots.')->end()
                ->arrayNode('renewal')
                    ->canBeEnabled()
                ->end()
            ->end();
    }

    /**
     * @param array{http_client: string, clock: string, encryption_key: string, ca_file: ?string, renewal: array{enabled: bool}} $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $services = $container->services();
        $http = service($config['http_client']);
        $clock = service($config['clock']);

        $services->set(DohResolver::class)->args([$http]);
        $services->set(PropagationWaiter::class)->args([service(DohResolver::class), $clock]);
        $services->set(CaaCheck::class)->args([service(DohResolver::class)]);
        $services->set(ChainVerifier::class)->args([$config['ca_file']]);
        $services->set(ChainCompleter::class)->args([$http, service(ChainVerifier::class)]);
        $services->set(TlsProbe::class)->args([10.0, $config['ca_file']]);
        $services->alias(CertificateProbe::class, TlsProbe::class);
        $services->set(DefuseSecretCipher::class)->args([$config['encryption_key']]);
        $services->alias(SecretCipher::class, DefuseSecretCipher::class);
        $services->set(ForgeApis::class)->args([$http, $clock]);

        if (!$config['renewal']['enabled']) {
            return;
        }

        $services->set(AcmeAccounts::class)->args([$http, service(AcmeProviderLocator::class), service(AcmeAccountStore::class), service(SecretCipher::class)]);
        $services->alias(AcmeAccountResolver::class, AcmeAccounts::class);
        $services->set(DefaultChallengeSolverFactory::class)->args([service(ChallengeProviderLocator::class), service(PropagationWaiter::class)]);
        $services->alias(ChallengeSolverFactory::class, DefaultChallengeSolverFactory::class);
        $services->set(Renewer::class)->args([
            service(CertificateStore::class),
            service(AcmeAccountResolver::class),
            service(ChallengeSolverFactory::class),
            service(CaaCheck::class),
            service(TargetProvisioning::class),
            service(CertificateProbe::class),
            service(ChainCompleter::class),
            service(SecretCipher::class),
            $clock,
        ]);
    }
}
