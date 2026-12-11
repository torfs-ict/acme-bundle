<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

use TorfsIct\Acme\Util\Data;

/**
 * An ACME authorization (RFC 8555 §7.1.4). Some CAs hand these out already
 * `valid` once the domain is pre-validated, e.g. through a persistent DNS record.
 */
final readonly class Authorization
{
    /**
     * @param list<Challenge> $challenges
     */
    public function __construct(
        public string $url,
        public string $status,
        public string $domain,
        public bool $wildcard,
        public array $challenges,
    ) {
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(string $url, array $data): self
    {
        $context = 'ACME authorization '.$url;
        $challenges = [];
        foreach (Data::mapList($data, 'challenges', $context) as $challenge) {
            $challenges[] = new Challenge(
                Data::string($challenge, 'type', $context),
                Data::string($challenge, 'url', $context),
                Data::optionalString($challenge, 'token', $context),
                Data::string($challenge, 'status', $context),
            );
        }

        return new self(
            $url,
            Data::string($data, 'status', $context),
            Data::string(Data::array($data, 'identifier', $context), 'value', $context),
            Data::bool($data, 'wildcard', $context, false),
            $challenges,
        );
    }

    public function challenge(string $type): ?Challenge
    {
        foreach ($this->challenges as $challenge) {
            if ($challenge->type === $type) {
                return $challenge;
            }
        }

        return null;
    }
}
