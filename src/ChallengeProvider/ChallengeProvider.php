<?php

declare(strict_types=1);

namespace TorfsIct\Acme\ChallengeProvider;

use TorfsIct\Acme\Util\ApiException;

/**
 * Answers ACME challenges for the domains one account (one set of DNS
 * credentials) controls. Only dns-01 for now: publishing and removing the
 * _acme-challenge TXT record. Waiting for public DNS to serve it is the
 * caller's job (Dns\PropagationWaiter), so a provider only does API calls.
 */
interface ChallengeProvider
{
    /**
     * Whether it can publish records for the domain (e.g. the domain falls in
     * one of its DNS zones).
     *
     * @throws ApiException
     */
    public function supports(string $domain): bool;

    /**
     * Publishes the dns-01 TXT value for the domain (a wildcard's lives at
     * its base name, RFC 8555 §8.4).
     *
     * @return string what cleanupDns01() needs to remove it again
     *
     * @throws ApiException
     */
    public function presentDns01(string $domain, string $value): string;

    /**
     * @throws ApiException
     */
    public function cleanupDns01(string $domain, string $handle): void;
}
