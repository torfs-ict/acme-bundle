<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Provisioner\Provisioner;
use TorfsIct\Acme\Provisioner\TargetState;
use TorfsIct\Acme\Renewal\Store\InstallTarget;

/**
 * What the application knows about its install targets: which provisioner
 * installs on each, configured for it, and the state that provisioner keeps
 * between runs.
 */
interface TargetProvisioning
{
    /**
     * @throws \Throwable when the target can't be resolved, e.g. its
     *                    connection is gone or isn't a provisioner: the
     *                    renewer reports it for that target
     */
    public function provisioner(InstallTarget $target): Provisioner;

    public function state(InstallTarget $target): TargetState;

    /**
     * Saves durably what the provisioner recorded: called after every install
     * attempt, failed ones too.
     */
    public function saveState(InstallTarget $target, TargetState $state): void;

    /**
     * How to name the target when its provisioner can't describe it, e.g.
     * "target 2 (Forge)".
     */
    public function fallbackLabel(InstallTarget $target): string;
}
