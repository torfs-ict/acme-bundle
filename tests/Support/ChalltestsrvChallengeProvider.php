<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Support;

use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\ChallengeProvider\ChallengeProvider;

/**
 * Publishes dns-01 records in Pebble's challtestsrv, the DNS server Pebble
 * validates against, for any domain.
 */
final class ChalltestsrvChallengeProvider implements ChallengeProvider
{
    /** @var array<string, string> record name => TXT value */
    public array $published = [];

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly string $base,
    ) {
    }

    public function supports(string $domain): bool
    {
        return true;
    }

    public function presentDns01(string $domain, string $value): string
    {
        $name = '_acme-challenge.'.$domain;
        $this->http->request('POST', $this->base.'/set-txt', ['json' => ['host' => $name.'.', 'value' => $value]])->getContent();
        $this->published[$name] = $value;

        return $name;
    }

    public function cleanupDns01(string $domain, string $handle): void
    {
        $this->http->request('POST', $this->base.'/clear-txt', ['json' => ['host' => $handle.'.']])->getContent();
        unset($this->published[$handle]);
    }
}
