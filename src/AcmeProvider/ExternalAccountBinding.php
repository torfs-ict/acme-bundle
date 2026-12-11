<?php

declare(strict_types=1);

namespace TorfsIct\Acme\AcmeProvider;

/**
 * RFC 8555 §7.3.4 credentials: the key id and the base64url HMAC key.
 */
final readonly class ExternalAccountBinding
{
    public function __construct(
        public string $kid,
        #[\SensitiveParameter]
        public string $hmacKey,
    ) {
    }
}
