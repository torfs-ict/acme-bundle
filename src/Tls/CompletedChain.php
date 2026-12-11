<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

/**
 * A chain after ChainCompleter: as served, or with the issuers it was missing.
 */
final readonly class CompletedChain
{
    /**
     * @param list<string> $fetchedFrom where each added issuer came from, in chain order
     */
    public function __construct(
        public string $pem,
        public ?string $problem,
        public array $fetchedFrom = [],
    ) {
    }

    public function wasCompleted(): bool
    {
        return [] !== $this->fetchedFrom;
    }
}
