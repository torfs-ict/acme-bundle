<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use TorfsIct\Acme\ChallengeProvider\ChallengeProvider;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;
use TorfsIct\Acme\Util\ApiException;

/**
 * Which challenge provider answers a certificate's challenges for a domain:
 * the certificate's own choice, if the application has one, or else one
 * whose DNS covers the domain (ChallengeProviderList does that much).
 */
interface ChallengeProviderLocator
{
    /**
     * @return ChallengeProvider|null null when none does
     *
     * @throws ApiException
     */
    public function providerFor(ManagedCertificate $certificate, string $domain): ?ChallengeProvider;
}
