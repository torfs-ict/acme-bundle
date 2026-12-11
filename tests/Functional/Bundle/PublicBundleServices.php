<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Functional\Bundle;

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Keeps the bundle's services, which are private and mostly unused in a test
 * kernel, so the test can fetch them.
 */
final class PublicBundleServices implements CompilerPassInterface
{
    public function process(ContainerBuilder $container): void
    {
        foreach ($container->getDefinitions() as $id => $definition) {
            if (str_starts_with($id, 'TorfsIct\\Acme\\')) {
                $definition->setPublic(true);
            }
        }
        foreach ($container->getAliases() as $id => $alias) {
            if (str_starts_with($id, 'TorfsIct\\Acme\\')) {
                $alias->setPublic(true);
            }
        }
    }
}
