<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

/**
 * The certificates of one site, through the legacy API.
 *
 * @internal
 */
final readonly class ForgeLegacySiteCertificates implements ForgeSiteCertificates
{
    public function __construct(
        private ForgeLegacyClient $client,
        private int $server,
        private int $site,
    ) {
    }

    public function installExisting(string $chainPem, #[\SensitiveParameter] string $keyPem): ForgeCertificate
    {
        return $this->client->installExistingCertificate($this->server, $this->site, $chainPem, $keyPem);
    }

    public function get(int $certificate): ForgeCertificate
    {
        return $this->client->certificate($this->server, $this->site, $certificate);
    }

    public function activate(int $certificate): void
    {
        $this->client->activateCertificate($this->server, $this->site, $certificate);
    }

    public function delete(int $certificate): void
    {
        $this->client->deleteCertificate($this->server, $this->site, $certificate);
    }
}
