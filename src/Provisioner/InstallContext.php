<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Provisioner;

/**
 * What a provisioner gets besides its own configuration: the certificate's
 * domains (the first is the common name) and what it remembered about the
 * target last time.
 */
final readonly class InstallContext
{
    /**
     * @param non-empty-list<string> $domains
     */
    public function __construct(
        public array $domains,
        public TargetState $state,
    ) {
    }
}
