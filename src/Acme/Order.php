<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

use TorfsIct\Acme\Util\Data;

/**
 * An ACME order (RFC 8555 §7.1.3). `url` comes from the Location header of
 * newOrder and is what gets persisted to resume an order on a later run.
 */
final readonly class Order
{
    /**
     * @param list<string> $identifiers
     * @param list<string> $authorizations
     */
    public function __construct(
        public string $url,
        public string $status,
        public array $identifiers,
        public array $authorizations,
        public string $finalize,
        public ?string $certificate,
        public ?string $error,
        public ?int $retryAfter = null,
    ) {
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(string $url, array $data, ?int $retryAfter = null): self
    {
        $context = 'ACME order '.$url;
        $identifiers = [];
        foreach (Data::mapList($data, 'identifiers', $context) as $identifier) {
            $identifiers[] = Data::string($identifier, 'value', $context);
        }
        $error = Data::optionalArray($data, 'error', $context);

        return new self(
            $url,
            Data::string($data, 'status', $context),
            $identifiers,
            Data::stringList($data, 'authorizations', $context),
            Data::string($data, 'finalize', $context),
            Data::optionalString($data, 'certificate', $context),
            [] === $error ? null : (\is_string($error['detail'] ?? null) ? $error['detail'] : json_encode($error, \JSON_THROW_ON_ERROR)),
            $retryAfter,
        );
    }
}
