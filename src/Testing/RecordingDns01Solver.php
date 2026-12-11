<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use TorfsIct\Acme\Acme\Dns01Solver;

/**
 * Records which TXT records dns-01 would publish and remove.
 */
final class RecordingDns01Solver implements Dns01Solver
{
    /** @var list<string> */
    public array $log = [];

    public bool $failCleanup = false;

    public function present(string $domain, string $value): void
    {
        $this->log[] = 'present '.$domain;
    }

    public function cleanup(string $domain, string $value): void
    {
        $this->log[] = 'cleanup '.$domain;
        if ($this->failCleanup) {
            throw new \RuntimeException('Cloudflare is down');
        }
    }
}
