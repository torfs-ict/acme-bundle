<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use TorfsIct\Acme\Util\ApiException;

/**
 * The certificates of one site (legacy API) or one of its domain records
 * (organization API), so the provisioner installs the same way on both.
 */
interface ForgeSiteCertificates
{
    /**
     * Installs a certificate issued elsewhere. Forge does it in the
     * background: poll get() until it is installed or failed.
     *
     * @throws ApiException
     */
    public function installExisting(string $chainPem, #[\SensitiveParameter] string $keyPem): ForgeCertificate;

    /**
     * @throws ApiException
     */
    public function get(int $certificate): ForgeCertificate;

    /**
     * @throws ApiException
     */
    public function activate(int $certificate): void;

    /**
     * @throws ApiException with status 404 when it is already gone
     */
    public function delete(int $certificate): void;
}
