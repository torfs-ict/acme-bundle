<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

/**
 * When to renew without ARI guidance: a share of the lifetime left ("33%"),
 * or a number of days left (30 or "30d").
 */
final readonly class RenewBefore
{
    private function __construct(
        public ?float $fraction,
        public ?int $days,
    ) {
    }

    public static function parse(mixed $value): self
    {
        if (\is_int($value) && $value > 0) {
            return new self(null, $value);
        }
        if (\is_string($value) && 1 === preg_match('/^(\d+)\s*d$/', $value, $matches) && (int) $matches[1] > 0) {
            return new self(null, (int) $matches[1]);
        }
        if (\is_string($value) && 1 === preg_match('/^(\d+(?:\.\d+)?)\s*%$/', $value, $matches) && (float) $matches[1] > 0 && (float) $matches[1] < 100) {
            return new self((float) $matches[1] / 100, null);
        }

        throw new \InvalidArgumentException('Renew before must be a percentage of the lifetime ("33%") or a number of days ("30d").');
    }

    public static function default(): self
    {
        // Let's Encrypt and the CA/B Forum's guidance: renew with a third of the lifetime left.
        return new self(1 / 3, null);
    }

    public function thresholdSeconds(int $lifetimeSeconds): int
    {
        return null !== $this->days ? $this->days * 86400 : (int) round($lifetimeSeconds * ($this->fraction ?? 0));
    }

    public function describe(): string
    {
        return null !== $this->days ? $this->days.' days' : round(($this->fraction ?? 0) * 100).'% of the lifetime';
    }
}
