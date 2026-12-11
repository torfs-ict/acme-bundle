<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal\Store;

/**
 * One place a managed certificate is installed. How to install there is the
 * application's TargetProvisioning to say.
 */
interface InstallTarget
{
    /**
     * The serial installed here last, as recorded by the engine: when nothing
     * readable is served, a target that has the current serial is left alone.
     */
    public function getInstalledSerial(): ?string;
}
