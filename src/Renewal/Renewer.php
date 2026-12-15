<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

use Symfony\Component\Clock\ClockInterface;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Acme\AcmeException;
use TorfsIct\Acme\Acme\CertificateIssuer;
use TorfsIct\Acme\Acme\IssuedCertificate;
use TorfsIct\Acme\Acme\OrderInvalid;
use TorfsIct\Acme\Acme\OrderStillPending;
use TorfsIct\Acme\Acme\PendingOrder;
use TorfsIct\Acme\Acme\PreferredChain;
use TorfsIct\Acme\Acme\RenewalInfo;
use TorfsIct\Acme\AcmeProvider\AcmeProviderException;
use TorfsIct\Acme\Dns\CaaCheck;
use TorfsIct\Acme\Provisioner\InstallContext;
use TorfsIct\Acme\Provisioner\Provisioner;
use TorfsIct\Acme\Renewal\Store\CertificateStore;
use TorfsIct\Acme\Renewal\Store\CertificateVersion;
use TorfsIct\Acme\Renewal\Store\InstallTarget;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;
use TorfsIct\Acme\Renewal\Store\NewVersion;
use TorfsIct\Acme\Security\SecretCipher;
use TorfsIct\Acme\Tls\Certificate as TlsCertificate;
use TorfsIct\Acme\Tls\CertificateProbe;
use TorfsIct\Acme\Tls\ChainCompleter;
use TorfsIct\Acme\Tls\CompletedChain;
use TorfsIct\Acme\Tls\ProbeResult;
use TorfsIct\Acme\Util\ApiException;

/**
 * One certificate, one run: look at what every target serves, decide whether
 * a new certificate is due, get it (or finish a pending order), install it
 * everywhere and check that it's actually served.
 *
 * Every change goes through the CertificateStore as it happens - a pending
 * order before the CA processes it, a new certificate before it's installed -
 * so a run that dies halfway loses nothing and never pays for an order twice.
 * The store changes the models it is given: the renewer reads them back.
 */
final class Renewer
{
    private const int VERIFY_INTERVAL_SECONDS = 10;

    /** @var \Closure(string): void */
    private \Closure $log;

    public function __construct(
        private readonly CertificateStore $store,
        private readonly AcmeAccountResolver $accounts,
        private readonly ChallengeSolverFactory $challenges,
        private readonly CaaCheck $caa,
        private readonly TargetProvisioning $targets,
        private readonly CertificateProbe $probe,
        private readonly ChainCompleter $chains,
        private readonly SecretCipher $cipher,
        private readonly ClockInterface $clock,
        private readonly DuePolicy $policy = new DuePolicy(),
    ) {
        $this->log = static function (string $message): void {};
    }

    /**
     * @param \Closure(string): void $log
     */
    public function setLogger(\Closure $log): void
    {
        $this->log = $log;
    }

    public function run(ManagedCertificate $certificate, bool $force = false, bool $dryRun = false, int $orderTimeoutSeconds = 300): CertificateReport
    {
        $report = new CertificateReport($certificate->getName(), $certificate->getDomains());

        try {
            $this->process($certificate, $report, $force, $dryRun, $orderTimeoutSeconds);
        } catch (\Throwable $e) {
            $report->fail($e->getMessage());
        }

        return $report;
    }

    /**
     * Installs a stored certificate again (rollback or repair), without
     * looking at whether anything is due.
     */
    public function reinstall(ManagedCertificate $certificate, ?CertificateVersion $version = null): CertificateReport
    {
        $report = new CertificateReport($certificate->getName(), $certificate->getDomains());
        $version ??= $certificate->getCurrent();
        if (null === $version) {
            $report->fail('no certificate has been issued yet');

            return $report;
        }

        $report->outcome = Outcome::Reinstalled;
        foreach ($certificate->getTargets() as $target) {
            $report->targets[] = $this->installAndVerify($certificate, $target, $version, $report);
        }
        $this->store->makeCurrent($certificate, $version);

        return $report;
    }

    /**
     * What every target serves right now, and when the certificate renews.
     * Changes nothing.
     */
    public function status(ManagedCertificate $certificate): CertificateReport
    {
        return $this->run($certificate, dryRun: true);
    }

    /**
     * Whether the certificate needs an order now, judged from the stored
     * certificate and the CA's ARI window alone - no probes, so it's cheap
     * enough to ask every hour (say, for short-lived certificates). A pending
     * order always does; a new one doesn't while the CA's rate limit holds
     * it. Without a stored certificate, one is needed.
     */
    public function needsOrder(ManagedCertificate $certificate): bool
    {
        if (null !== $certificate->getPendingOrderUrl()) {
            return true;
        }
        $now = $this->clock->now();
        $notBefore = $certificate->getOrderNotBefore();
        if (null !== $notBefore && $now < $notBefore) {
            return false;
        }
        $stored = $certificate->getCurrent();
        if (null === $stored) {
            return true;
        }

        $current = TlsCertificate::fromPem($stored->getChainPem());
        $ari = $this->renewalInfo($certificate, $current, new CertificateReport($certificate->getName(), $certificate->getDomains()));

        return $this->policy->decide($current, $certificate->getDomains(), RenewBefore::parse($certificate->getRenewBefore()), $ari, $now)->due;
    }

    private function process(ManagedCertificate $certificate, CertificateReport $report, bool $force, bool $dryRun, int $orderTimeoutSeconds): void
    {
        $now = $this->clock->now();
        $stored = $certificate->getCurrent();

        $probes = [];
        foreach ($certificate->getTargets() as $i => $target) {
            $probes[$i] = $this->probeTarget($certificate, $target);
        }

        // Ours if we have one; otherwise whatever is served now (e.g. the
        // hand-installed certificate this one takes over from).
        $current = null !== $stored ? TlsCertificate::fromPem($stored->getChainPem()) : $this->servedCertificate($certificate, $probes);
        $ari = $this->renewalInfo($certificate, $current, $report);
        $decision = $this->policy->decide($current, $certificate->getDomains(), RenewBefore::parse($certificate->getRenewBefore()), $ari, $now);
        $report->reason = $decision->reason;
        $report->renewAt = $decision->renewAt;
        $report->explanationUrl = $decision->explanationUrl;
        $report->pendingSince = $certificate->getPendingSince();

        $pending = $certificate->getPendingOrderUrl();
        $notBefore = $certificate->getOrderNotBefore();
        if (null === $pending && null !== $notBefore && $now < $notBefore && ($force || $decision->due)) {
            // Even forced: another order would only be rate-limited again. A
            // served certificate close to expiry still raises its own alert.
            $report->outcome = Outcome::Due;
            $report->notes[] = \sprintf('a new certificate is due, but the CA rate-limited new orders until %s', $notBefore->format('Y-m-d H:i T'));
            $report->targets = $this->statuses($certificate, $probes);

            return;
        }
        if ($force || $decision->due || null !== $pending) {
            $why = null !== $pending ? 'resuming the pending order' : ($force && !$decision->due ? 'forced' : $decision->reason);
            if ($dryRun) {
                $report->outcome = Outcome::Due;
                $report->notes[] = 'a new certificate is due: '.$why;
                if (null === $pending) {
                    $caa = $this->caaProblem($certificate, null, $report);
                    if (null !== $caa) {
                        $report->notes[] = 'the order would fail: '.$caa;
                    }
                }
                $report->targets = $this->statuses($certificate, $probes);

                return;
            }

            ($this->log)(\sprintf('%s: requesting a new certificate (%s)', $certificate->getName(), $why));
            // Only a certificate issued here can be replaced: one taken over
            // from elsewhere belongs to another account, and the CA may refuse
            // it. Its ARI window still decides the timing (ARI lookups aren't
            // tied to an account).
            $replaces = null !== $stored && null !== $ari ? $current->certId() : null;
            $issued = $this->issue($certificate, $replaces, $report, $orderTimeoutSeconds);
            if (null === $issued) {
                $report->targets = $this->statuses($certificate, $probes);

                return;
            }

            $report->outcome = Outcome::Renewed;
            $report->issuedSerial = $issued->getSerial();
            foreach ($certificate->getTargets() as $target) {
                $report->targets[] = $this->installAndVerify($certificate, $target, $issued, $report);
            }

            return;
        }

        if (null === $stored) {
            $report->targets = $this->statuses($certificate, $probes);

            return;
        }

        // Not due, but a target may not serve our current certificate: a new
        // target, a failed install on an earlier run, or someone changed it by
        // hand. Or it serves it with a chain that doesn't verify (a copy
        // installed before chains were completed): installing it again
        // completes the chain first. Nothing readable on a target that already
        // has it is left be: that's the probe's problem, not the target's.
        foreach ($certificate->getTargets() as $i => $target) {
            $label = $this->label($certificate, $target);
            $served = $probes[$i]->certificate;
            $servesCurrent = $served?->serial === $stored->getSerial();
            if (($servesCurrent && $probes[$i]->trusted) || (null === $served && $target->getInstalledSerial() === $stored->getSerial())) {
                $report->targets[] = new TargetStatus($label, $probes[$i], null, null);
                continue;
            }
            $what = match (true) {
                null === $served => 'doesn\'t have the current certificate yet',
                $servesCurrent => 'serves the current certificate, but its chain doesn\'t verify',
                default => 'serves a different certificate',
            };

            if ($dryRun) {
                $report->notes[] = match (true) {
                    null === $served => \sprintf('%s doesn\'t have serial %s yet; it would be installed', $label, $stored->getSerial()),
                    $servesCurrent => \sprintf('%s serves serial %s, but its chain doesn\'t verify (%s); it would be reinstalled', $label, $served->serial, $probes[$i]->error ?? 'unknown error'),
                    default => \sprintf('%s serves serial %s instead of %s; it would be reinstalled', $label, $served->serial, $stored->getSerial()),
                };
                $report->targets[] = new TargetStatus($label, $probes[$i], null, null);
                continue;
            }

            ($this->log)(\sprintf('%s: %s %s, installing', $certificate->getName(), $label, $what));
            $report->outcome = Outcome::Reinstalled;
            $report->targets[] = $this->installAndVerify($certificate, $target, $stored, $report);
        }
    }

    private function issue(ManagedCertificate $certificate, ?string $replaces, CertificateReport $report, int $orderTimeoutSeconds): ?CertificateVersion
    {
        $account = $certificate->getAccount();
        try {
            $acme = $this->accounts->client($account);
        } catch (AcmeProviderException $e) {
            $report->fail($e->getMessage());

            return null;
        }

        $issuer = new CertificateIssuer($acme, $this->challenges->forCertificate($certificate), $this->clock, $orderTimeoutSeconds);
        $pendingUrl = $certificate->getPendingOrderUrl();
        $pendingKey = $certificate->getPendingOrderKey();
        $resume = null === $pendingUrl || null === $pendingKey
            ? null
            : new PendingOrder($pendingUrl, $this->cipher->decrypt($pendingKey), $certificate->getPendingSince() ?? $this->clock->now());

        if (null === $resume) {
            $caa = $this->caaProblem($certificate, $acme, $report);
            if (null !== $caa) {
                $report->fail($caa);

                return null;
            }
        }

        try {
            $issued = $issuer->issue(
                $certificate->getDomains(),
                $certificate->getKeyType(),
                $resume,
                function (PendingOrder $order) use ($certificate, $orderTimeoutSeconds): void {
                    $this->store->savePendingOrder($certificate, $order->orderUrl, $this->cipher->encrypt($order->keyPem), $order->createdAt);
                    ($this->log)(\sprintf('%s: order placed, waiting up to %ds for the CA to issue it', $certificate->getName(), $orderTimeoutSeconds));
                },
                $replaces,
                $account->getProfile(),
                $account->getPreferredChain(),
            );
        } catch (OrderStillPending $e) {
            $report->outcome = Outcome::Pending;
            $report->pendingSince = $certificate->getPendingSince();
            $report->notes[] = $e->getMessage();

            return null;
        } catch (OrderInvalid $e) {
            $this->store->clearPendingOrder($certificate);
            $report->fail($e->getMessage());

            return null;
        } catch (AcmeException $e) {
            if (!$e->isType('rateLimited') || null === $e->retryAfter) {
                throw $e;
            }
            $until = $this->clock->now()->modify(\sprintf('+%d seconds', $e->retryAfter));
            $this->store->holdOrdersUntil($certificate, $until);
            $report->fail(\sprintf('%s - no new order until %s', $e->getMessage(), $until->format('Y-m-d H:i T')));

            return null;
        }
        if (null !== $certificate->getOrderNotBefore()) {
            $this->store->holdOrdersUntil($certificate, null);
        }

        $preferred = $account->getPreferredChain();
        if (null !== $preferred && !PreferredChain::matches($issued->chainPem, $preferred)) {
            $report->notes[] = \sprintf('None of the CA\'s chains goes up to "%s"; kept its default chain.', $preferred);
        }

        return $this->keep($certificate, $issued, $report);
    }

    private function keep(ManagedCertificate $certificate, IssuedCertificate $issued, CertificateReport $report): CertificateVersion
    {
        $leaf = TlsCertificate::fromPem($issued->chainPem);
        $report->pendingSince = null;

        // A CA may hand back a certificate it issued before (some test CAs
        // do): that one goes with the key stored for it, not with this
        // order's new key, so keep using the version we have.
        $known = $this->store->versionBySerial($certificate, $leaf->serial);
        if (null !== $known) {
            $this->store->makeCurrent($certificate, $known);
            $this->store->clearPendingOrder($certificate);
            $report->notes[] = \sprintf('The CA handed back serial %s, which was issued before; that version is used again.', $leaf->serial);
            ($this->log)(\sprintf('%s: the CA handed back serial %s, issued before; using that version again', $certificate->getName(), $leaf->serial));

            return $known;
        }

        $chain = $this->chains->complete($issued->chainPem);
        $version = $this->store->addVersion($certificate, new NewVersion(
            $leaf->serial,
            $leaf->notBefore,
            $leaf->notAfter,
            $chain->pem,
            $this->cipher->encrypt($issued->keyPem),
            $this->clock->now(),
            $chain->problem,
        ));
        $this->store->makeCurrent($certificate, $version);
        $this->store->clearPendingOrder($certificate);
        ($this->log)(\sprintf('%s: issued serial %s, valid until %s', $certificate->getName(), $leaf->serial, $leaf->notAfter->format('Y-m-d')));
        $this->noteCompleted($certificate, $chain, $report);

        return $version;
    }

    /**
     * Why the CA's CAA identities may not issue for the certificate's domains;
     * a lookup that fails is only a note - the CA checks CAA itself. Without a
     * client (a dry run), one that only reads the CA's directory.
     */
    private function caaProblem(ManagedCertificate $certificate, ?AcmeClient $acme, CertificateReport $report): ?string
    {
        try {
            $acme ??= $this->accounts->directoryClient($certificate->getAccount());

            return $this->caa->problem($certificate->getDomains(), $acme->caaIdentities());
        } catch (ApiException|AcmeException|AcmeProviderException $e) {
            $report->notes[] = 'CAA lookup failed, ordering anyway: '.$e->getMessage();

            return null;
        }
    }

    private function noteCompleted(ManagedCertificate $certificate, CompletedChain $chain, CertificateReport $report): void
    {
        if ($chain->wasCompleted()) {
            $message = \sprintf('the CA left out an intermediate; completed the chain from %s', implode(', ', $chain->fetchedFrom));
            ($this->log)(\sprintf('%s: %s', $certificate->getName(), $message));
            $report->notes[] = ucfirst($message).'.';
        }
    }

    private function installAndVerify(ManagedCertificate $certificate, InstallTarget $target, CertificateVersion $version, CertificateReport $report): TargetStatus
    {
        $label = $this->label($certificate, $target);

        // Served as is, an incomplete chain breaks every client that doesn't
        // fetch the missing intermediate itself. Complete it if the CA says
        // where its issuer is (a version stored before that was done), or
        // keep what's there.
        $chain = $this->chains->complete($version->getChainPem());
        if ($chain->wasCompleted()) {
            $this->store->completeChain($version, $chain->pem);
            $this->noteCompleted($certificate, $chain, $report);
        }
        if (null !== $chain->problem) {
            $error = \sprintf('not installed: %s', $chain->problem);
            $report->fail(\sprintf('%s: %s', $label, $error));

            return new TargetStatus($label, $this->probeTarget($certificate, $target), null, $error);
        }

        try {
            [$provisioner, $context] = $this->resolve($certificate, $target);
            ($this->log)(\sprintf('%s: installing on %s', $certificate->getName(), $label));
            try {
                $action = $provisioner->install($context, new IssuedCertificate($version->getChainPem(), $this->cipher->decrypt($version->getEncryptedKey())));
                $this->store->recordInstalled($target, $version->getSerial());
            } finally {
                // What the provisioner recorded before a failure still counts.
                $this->targets->saveState($target, $context->state);
            }
        } catch (\Throwable $e) {
            $report->fail(\sprintf('%s: install failed: %s', $label, $e->getMessage()));

            return new TargetStatus($label, $this->probeTarget($certificate, $target), null, $e->getMessage());
        }

        $waited = 0;
        while (true) {
            $probe = $this->probeTarget($certificate, $target);
            if ($probe->certificate?->serial === $version->getSerial()) {
                if ($probe->trusted) {
                    return new TargetStatus($label, $probe, $action, null);
                }
                // Served, but not as a working chain: the next run would only
                // install it again, so this one says so.
                $error = \sprintf('installed, but %s still serves a chain that doesn\'t verify: %s', $probe->address, $probe->error ?? 'unknown error');
                $report->fail(\sprintf('%s: %s', $label, $error));

                return new TargetStatus($label, $probe, $action, $error);
            }
            if ($waited >= $provisioner->propagationSeconds()) {
                $error = \sprintf('installed, but %s still serves %s after %ds', $probe->address, null === $probe->certificate ? 'nothing readable' : 'serial '.$probe->certificate->serial, $waited);
                $report->fail(\sprintf('%s: %s', $label, $error));

                return new TargetStatus($label, $probe, $action, $error);
            }
            $this->clock->sleep(self::VERIFY_INTERVAL_SECONDS);
            $waited += self::VERIFY_INTERVAL_SECONDS;
        }
    }

    /**
     * @return array{Provisioner, InstallContext}
     */
    private function resolve(ManagedCertificate $certificate, InstallTarget $target): array
    {
        return [$this->targets->provisioner($target), new InstallContext($certificate->getDomains(), $this->targets->state($target))];
    }

    private function label(ManagedCertificate $certificate, InstallTarget $target): string
    {
        try {
            [$provisioner, $context] = $this->resolve($certificate, $target);

            return $provisioner->describe($context);
        } catch (\Throwable) {
            return $this->targets->fallbackLabel($target);
        }
    }

    private function probeTarget(ManagedCertificate $certificate, InstallTarget $target): ProbeResult
    {
        $fallbackHost = $certificate->getDomains()[0];
        try {
            [$provisioner, $context] = $this->resolve($certificate, $target);
            $endpoint = $provisioner->probeEndpoint($context);
        } catch (\Throwable $e) {
            return new ProbeResult($fallbackHost, $fallbackHost, null, false, 'could not determine the address to check: '.$e->getMessage());
        }

        return $this->probe->probe($endpoint->host, $endpoint->address);
    }

    /**
     * @param array<int, ProbeResult> $probes
     */
    private function servedCertificate(ManagedCertificate $certificate, array $probes): ?TlsCertificate
    {
        $served = null;
        foreach ($probes as $probe) {
            $candidate = $probe->certificate;
            if (null === $candidate || !$candidate->covers($certificate->getDomains()[0])) {
                continue;
            }
            // The one expiring first decides: that's the target that needs it soonest.
            if (null === $served || $candidate->notAfter < $served->notAfter) {
                $served = $candidate;
            }
        }

        return $served;
    }

    private function renewalInfo(ManagedCertificate $certificate, ?TlsCertificate $current, CertificateReport $report): ?RenewalInfo
    {
        $certId = $current?->certId();
        if (null === $certId) {
            return null;
        }

        try {
            return $this->accounts->directoryClient($certificate->getAccount())->renewalInfo($certId);
        } catch (\Throwable $e) {
            $report->notes[] = 'ARI lookup failed, falling back to the lifetime rule: '.$e->getMessage();

            return null;
        }
    }

    /**
     * @param array<int, ProbeResult> $probes
     *
     * @return list<TargetStatus>
     */
    private function statuses(ManagedCertificate $certificate, array $probes): array
    {
        $statuses = [];
        foreach ($certificate->getTargets() as $i => $target) {
            $statuses[] = new TargetStatus($this->label($certificate, $target), $probes[$i], null, null);
        }

        return $statuses;
    }
}
