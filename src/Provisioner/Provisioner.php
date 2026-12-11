<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Provisioner;

use TorfsIct\Acme\Acme\IssuedCertificate;
use TorfsIct\Acme\Util\ApiException;

/**
 * Puts a certificate where it's served, for one install target (a Forge
 * site, a load balancer, ...): the object is built with its credentials and
 * the target's configuration. The renewal engine checks the result over TLS
 * afterwards, at probeEndpoint().
 */
interface Provisioner
{
    /**
     * A short human description, e.g. "Forge server web-1, site www.example.com".
     */
    public function describe(InstallContext $context): string;

    /**
     * Called when the application saves the target: look up and keep in the
     * state what describe() wants to show (names rather than ids).
     *
     * @throws ApiException
     */
    public function remember(InstallContext $context): void;

    /**
     * Installs and activates the certificate.
     *
     * @return string a one-line summary of what was done
     *
     * @throws ApiException
     */
    public function install(InstallContext $context, IssuedCertificate $certificate): string;

    /**
     * @throws ApiException
     */
    public function probeEndpoint(InstallContext $context): ProbeEndpoint;

    /**
     * Seconds a fresh install may take before the probe endpoint serves it.
     */
    public function propagationSeconds(): int;
}
