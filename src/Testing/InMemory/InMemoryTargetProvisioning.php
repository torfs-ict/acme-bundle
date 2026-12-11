<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\Provisioner\Provisioner;
use TorfsIct\Acme\Provisioner\TargetState;
use TorfsIct\Acme\Renewal\Store\InstallTarget;
use TorfsIct\Acme\Renewal\TargetProvisioning;

/**
 * Resolves an InMemoryInstallTarget to the provisioner it holds, and keeps
 * that provisioner's state on it.
 */
final readonly class InMemoryTargetProvisioning implements TargetProvisioning
{
    public function provisioner(InstallTarget $target): Provisioner
    {
        return self::inMemory($target)->provisioner ?? throw new \LogicException(\sprintf('Target "%s" has no provisioner.', self::inMemory($target)->label));
    }

    public function state(InstallTarget $target): TargetState
    {
        return new TargetState(self::inMemory($target)->state);
    }

    public function saveState(InstallTarget $target, TargetState $state): void
    {
        self::inMemory($target)->state = $state->all();
    }

    public function fallbackLabel(InstallTarget $target): string
    {
        return self::inMemory($target)->label;
    }

    private static function inMemory(InstallTarget $target): InMemoryInstallTarget
    {
        return $target instanceof InMemoryInstallTarget ? $target : throw new \LogicException(\sprintf('%s only knows %s, not %s.', self::class, InMemoryInstallTarget::class, $target::class));
    }
}
