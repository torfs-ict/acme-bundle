<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Util;

/**
 * A failed call to one of the provider APIs (Forge, Cloudflare, a CA's own API)
 * or to DNS-over-HTTPS: an HTTP or transport error, or a malformed response.
 */
final class ApiException extends \RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $status = 0,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }
}
