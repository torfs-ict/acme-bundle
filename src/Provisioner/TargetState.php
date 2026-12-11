<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Provisioner;

/**
 * What a provisioner remembers between runs about one install target, e.g.
 * the id of the certificate it installed last, so the next install can
 * remove it. The application stores it (encrypted: anything in here may be a
 * secret) and hands it back next time.
 *
 * Changes are kept in memory; the caller persists the state once the
 * provisioner returns, or throws: what was recorded before a failure must
 * not be lost.
 */
final class TargetState
{
    private bool $changed = false;

    /**
     * @param array<string, string> $values
     */
    public function __construct(
        private array $values = [],
    ) {
    }

    public function get(string $key): ?string
    {
        return $this->values[$key] ?? null;
    }

    public function set(string $key, ?string $value): void
    {
        if (($this->values[$key] ?? null) === $value) {
            return;
        }
        if (null === $value) {
            unset($this->values[$key]);
        } else {
            $this->values[$key] = $value;
        }
        $this->changed = true;
    }

    public function hasChanged(): bool
    {
        return $this->changed;
    }

    /**
     * @return array<string, string>
     */
    public function all(): array
    {
        return $this->values;
    }
}
