<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

/**
 * The certificates of one domain record, through the organization API.
 *
 * @internal
 */
final readonly class ForgeDomainCertificates implements ForgeSiteCertificates
{
    public function __construct(
        private ForgeOrganizationClient $client,
        private int $server,
        private int $site,
        private int $domain,
    ) {
    }

    public function installExisting(string $chainPem, #[\SensitiveParameter] string $keyPem): ForgeCertificate
    {
        return $this->client->installExistingCertificate($this->server, $this->site, $this->domain, $chainPem, $keyPem, true);
    }

    public function get(int $certificate): ForgeCertificate
    {
        return $this->client->certificate($this->server, $this->site, $this->domain, $certificate);
    }

    public function activate(int $certificate): void
    {
        $this->client->enableCertificate($this->server, $this->site, $this->domain, $certificate);
    }

    public function delete(int $certificate): void
    {
        $this->client->deleteCertificate($this->server, $this->site, $this->domain, $certificate);
    }
}
