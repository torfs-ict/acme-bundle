<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\Acme\RenewalInfo;
use TorfsIct\Acme\Tls\Certificate;

/**
 * Whether a certificate needs replacing: the CA's ARI window when it has one,
 * otherwise the configured share of the lifetime (default: a third) left.
 */
final class DuePolicy
{
    /**
     * @param non-empty-list<string> $domains
     */
    public function decide(?Certificate $current, array $domains, RenewBefore $renewBefore, ?RenewalInfo $ari, \DateTimeImmutable $now): Decision
    {
        if (null === $current) {
            return new Decision(true, 'no certificate yet', null);
        }

        foreach ($domains as $domain) {
            if (!$current->covers($domain)) {
                return new Decision(true, \sprintf('the certificate does not cover %s', $domain), null);
            }
        }

        $threshold = $renewBefore->thresholdSeconds($current->lifetimeSeconds());
        $renewAt = $current->notAfter->modify(\sprintf('-%d seconds', $threshold));

        if ($current->isExpired($now)) {
            return new Decision(true, 'the certificate has expired', $renewAt);
        }

        // A window that opens after expiry is nonsense; fall back to the lifetime rule.
        if (null !== $ari && $ari->start < $current->notAfter) {
            // ARI overrides the lifetime rule both ways: earlier for e.g. a mass
            // revocation, later when the CA spreads renewals out.
            if ($ari->isDue($now)) {
                return new Decision(true, \sprintf('the CA\'s renewal window (ARI) opened on %s', $ari->start->format('Y-m-d H:i')), $ari->start, $ari->explanationUrl);
            }

            return new Decision(false, \sprintf('renewal window (ARI) opens %s', $ari->start->format('Y-m-d H:i')), $ari->start, $ari->explanationUrl);
        }

        if ($now >= $renewAt) {
            return new Decision(true, \sprintf('less than %s left (%.1f days)', $renewBefore->describe(), $current->remainingDays($now)), $renewAt);
        }

        return new Decision(false, \sprintf('renews with %s left', $renewBefore->describe()), $renewAt);
    }
}
