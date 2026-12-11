<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing\InMemory;

use TorfsIct\Acme\Provisioner\Provisioner;
use TorfsIct\Acme\Renewal\Store\InstallTarget;

/**
 * An install target kept in memory, with the provisioner that installs on it
 * (none: the target can't be resolved) and that provisioner's state.
 */
final class InMemoryInstallTarget implements InstallTarget
{
    public ?string $installedSerial = null;

    /**
     * @param array<string, string> $state
     */
    public function __construct(
        public ?Provisioner $provisioner,
        public string $label = 'target',
        public array $state = [],
    ) {
    }

    public function getInstalledSerial(): ?string
    {
        return $this->installedSerial;
    }
}
