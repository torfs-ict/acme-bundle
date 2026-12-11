<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * An ACME problem document (RFC 8555 §6.7), or a transport-level failure.
 */
final class AcmeException extends \RuntimeException
{
    public function __construct(
        string $message,
        public readonly ?string $type = null,
        public readonly int $status = 0,
        ?\Throwable $previous = null,
        /** Seconds the CA asks to wait (Retry-After), e.g. on rateLimited. */
        public readonly ?int $retryAfter = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /**
     * @param array<array-key, mixed> $problem
     */
    public static function fromProblem(array $problem, int $status, string $context, ?int $retryAfter = null): self
    {
        $type = \is_string($problem['type'] ?? null) ? $problem['type'] : null;
        $detail = \is_string($problem['detail'] ?? null) ? $problem['detail'] : 'no detail given';

        return new self(\sprintf('%s: %s (%s, HTTP %d)', $context, $detail, $type ?? 'unknown problem', $status), $type, $status, retryAfter: $retryAfter);
    }

    public function isType(string $shortType): bool
    {
        return 'urn:ietf:params:acme:error:'.$shortType === $this->type;
    }
}
