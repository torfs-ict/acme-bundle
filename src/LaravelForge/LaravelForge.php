<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use Symfony\Component\Clock\ClockInterface;
use TorfsIct\Acme\Acme\IssuedCertificate;
use TorfsIct\Acme\Provisioner\InstallContext;
use TorfsIct\Acme\Provisioner\ProbeEndpoint;
use TorfsIct\Acme\Provisioner\Provisioner;
use TorfsIct\Acme\Util\ApiException;

/**
 * Installs certificates on a Forge site (including a load balancer): as an
 * existing certificate, activated, after which the one it installed before is
 * removed.
 */
final readonly class LaravelForge implements Provisioner
{
    /** Where the id of the certificate installed last is kept. */
    public const string INSTALLED_ID = 'forge_certificate_id';

    /** The server's and site's names, looked up by remember(). */
    public const string SERVER_NAME = 'forge_server_name';
    public const string SITE_NAME = 'forge_site_name';

    private const int POLL_SECONDS = 5;

    public function __construct(
        private ForgeApi $forge,
        private ForgeTarget $target,
        private ClockInterface $clock,
        private int $timeoutSeconds = 180,
    ) {
    }

    public function describe(InstallContext $context): string
    {
        $server = $context->state->get(self::SERVER_NAME);
        $site = $context->state->get(self::SITE_NAME);
        if (null === $server || null === $site) {
            return \sprintf('Forge server %d, site %d (%s)', $this->target->server, $this->target->site, $this->domain($context));
        }

        // The domain only when it isn't the site's own name.
        return \sprintf('Forge server %s, site %s', $server, $site).($this->domain($context) === $site ? '' : \sprintf(' (%s)', $this->domain($context)));
    }

    public function remember(InstallContext $context): void
    {
        $site = array_find($this->forge->sites($this->target->server), fn (ForgeSite $s): bool => $s->id === $this->target->site);
        $context->state->set(self::SERVER_NAME, $this->forge->server($this->target->server)->name);
        $context->state->set(self::SITE_NAME, $site?->name);
    }

    public function install(InstallContext $context, IssuedCertificate $certificate): string
    {
        $certificates = $this->forge->certificates($this->target->server, $this->target->site, $this->domain($context));
        $label = $this->describe($context);

        $installed = $certificates->installExisting($certificate->chainPem, $certificate->keyPem);
        $installed = $this->waitUntil($certificates, $label, $installed, static fn (ForgeCertificate $c): bool => $c->isInstalled() || $c->isFailed());
        if ($installed->isFailed()) {
            throw new ApiException(\sprintf('Forge could not install the certificate on %s (status "%s").', $label, $installed->status));
        }
        if (!$installed->active) {
            $certificates->activate($installed->id);
            $installed = $this->waitUntil($certificates, $label, $installed, static fn (ForgeCertificate $c): bool => $c->active || $c->isFailed());
            if (!$installed->active) {
                throw new ApiException(\sprintf('Forge installed certificate %d on %s but did not activate it (status "%s").', $installed->id, $label, $installed->status));
            }
        }

        $previous = $context->state->get(self::INSTALLED_ID);
        $context->state->set(self::INSTALLED_ID, (string) $installed->id);

        $summary = \sprintf('installed and activated as Forge certificate %d', $installed->id);
        if (null !== $previous && (int) $previous !== $installed->id) {
            try {
                $certificates->delete((int) $previous);
                $summary .= \sprintf(', removed previous certificate %s', $previous);
            } catch (ApiException $e) {
                if (404 !== $e->status) {
                    $summary .= \sprintf(' (could not remove previous certificate %s: %s)', $previous, $e->getMessage());
                }
            }
        }

        return $summary;
    }

    public function probeEndpoint(InstallContext $context): ProbeEndpoint
    {
        return new ProbeEndpoint(
            $this->domain($context),
            $this->target->connectTo ?? $this->forge->server($this->target->server)->ipAddress,
        );
    }

    public function propagationSeconds(): int
    {
        return 60;
    }

    private function domain(InstallContext $context): string
    {
        return $this->target->domain ?? $context->domains[0];
    }

    /**
     * @param \Closure(ForgeCertificate): bool $done
     */
    private function waitUntil(ForgeSiteCertificates $certificates, string $label, ForgeCertificate $certificate, \Closure $done): ForgeCertificate
    {
        $waited = 0;
        while (!$done($certificate)) {
            if ($waited >= $this->timeoutSeconds) {
                throw new ApiException(\sprintf('Forge certificate %d on %s is still "%s" after %ds.', $certificate->id, $label, $certificate->status, $this->timeoutSeconds));
            }
            $this->clock->sleep(self::POLL_SECONDS);
            $waited += self::POLL_SECONDS;
            $certificate = $certificates->get($certificate->id);
        }

        return $certificate;
    }
}
