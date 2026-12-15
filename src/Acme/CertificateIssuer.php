<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

use Symfony\Component\Clock\ClockInterface;
use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;

/**
 * Drives one order from creation (or resumption) to a downloaded certificate.
 */
final class CertificateIssuer
{
    public function __construct(
        private readonly AcmeClient $acme,
        private readonly ?Dns01Solver $dns01Solver,
        private readonly ClockInterface $clock,
        private readonly int $timeoutSeconds = 300,
        private readonly int $pollSeconds = 5,
    ) {
    }

    /**
     * @param non-empty-list<string>       $domains
     * @param \Closure(PendingOrder): void $persist        called once the order exists, before anything can fail
     * @param string|null                  $preferredChain the issuer name of the chain to take, when the CA offers several
     *
     * @throws OrderStillPending when the CA hasn't finished within the timeout
     * @throws OrderInvalid      when the CA rejected the order (drop the pending order)
     * @throws AcmeException     on any other failure (the pending order can be retried)
     */
    public function issue(
        array $domains,
        KeyType $keyType,
        ?PendingOrder $resume,
        \Closure $persist,
        ?string $replaces = null,
        ?string $profile = null,
        ?string $preferredChain = null,
    ): IssuedCertificate {
        if (null !== $resume) {
            $keyPem = $resume->keyPem;
            $order = $this->resume($resume);
        } else {
            $keyPem = OpenSsl::exportKey(OpenSsl::generateKey($keyType));
            $order = $this->placeOrder($domains, $replaces, $profile);
            $persist(new PendingOrder($order->url, $keyPem, $this->clock->now()));
        }

        $elapsed = 0;

        if ('pending' === $order->status) {
            $this->authorize($order, $elapsed);
            $order = $this->poll($order, ['pending'], $elapsed);
        }

        if ('ready' === $order->status) {
            $key = OpenSsl::loadKey($keyPem);
            /** @var non-empty-list<string> $identifiers */
            $identifiers = [] === $order->identifiers ? $domains : $order->identifiers;
            // Keep the configured order (first = common name) for names the order also has.
            $names = array_values(array_unique([...array_intersect($domains, $identifiers), ...$identifiers]));
            $order = $this->acme->finalize($order, OpenSsl::createCsr($key, $names));
        }

        $order = $this->poll($order, ['ready', 'processing'], $elapsed);

        if ('invalid' === $order->status) {
            throw new OrderInvalid(\sprintf('The ACME order %s is invalid: %s', $order->url, $order->error ?? 'no error detail'));
        }
        if ('valid' !== $order->status || null === $order->certificate) {
            throw new AcmeException(\sprintf('The ACME order %s ended as "%s": %s', $order->url, $order->status, $order->error ?? 'no error detail'));
        }

        return new IssuedCertificate($this->acme->downloadCertificate($order->certificate, $preferredChain), $keyPem);
    }

    private function resume(PendingOrder $resume): Order
    {
        try {
            return $this->acme->order($resume->orderUrl);
        } catch (AcmeException $e) {
            // Expired orders are purged after a while (Let's Encrypt: days
            // after their 7-day lifetime): one that is gone can't be resumed.
            if (404 === $e->status) {
                throw new OrderInvalid(\sprintf('The CA no longer has the ACME order %s; a new one is needed.', $resume->orderUrl), 0, $e);
            }
            throw $e;
        }
    }

    /**
     * @param non-empty-list<string> $domains
     */
    private function placeOrder(array $domains, ?string $replaces, ?string $profile): Order
    {
        try {
            return $this->acme->newOrder($domains, $replaces, $profile);
        } catch (AcmeException $e) {
            // The CA won't take this replaces: it already has a replacement on
            // record (e.g. an earlier run's order), or the certificate belongs
            // to another account (one issued before the account changed). A
            // plain new order is the documented fallback.
            if (null !== $replaces && ($e->isType('alreadyReplaced') || $e->isType('conflict') || $e->isType('unauthorized'))) {
                return $this->acme->newOrder($domains, null, $profile);
            }
            throw $e;
        }
    }

    private function authorize(Order $order, int &$elapsed): void
    {
        /** @var list<array{string, string}> $published */
        $published = [];

        try {
            $toPoll = [];
            foreach ($order->authorizations as $url) {
                $authorization = $this->acme->authorization($url);
                if ('valid' === $authorization->status) {
                    continue;
                }
                if ('pending' !== $authorization->status) {
                    // Invalid, expired, deactivated or revoked: the order can't complete any more.
                    throw new OrderInvalid(\sprintf('The authorization for %s is "%s"; a new order is needed.', $authorization->domain, $authorization->status));
                }

                $challenge = $authorization->challenge('dns-01');
                if (null === $challenge || null === $this->dns01Solver) {
                    throw new AcmeException(\sprintf('The authorization for %s needs validation, but %s. Check that a challenge provider covers the domain, or that it is pre-validated with the CA.', $authorization->domain, null === $challenge ? 'the CA offers no dns-01 challenge' : 'no challenge provider is set up for it'));
                }

                $value = $this->acme->dns01Value($challenge);
                $this->dns01Solver->present($authorization->domain, $value);
                $published[] = [$authorization->domain, $value];
                $this->acme->respondToChallenge($challenge);
                $toPoll[] = $url;
            }

            foreach ($toPoll as $url) {
                while (true) {
                    $authorization = $this->acme->authorization($url);
                    if ('valid' === $authorization->status) {
                        break;
                    }
                    if ('pending' !== $authorization->status) {
                        // The CA invalidates the whole order with it: start over next time.
                        throw new OrderInvalid(\sprintf('Validation of %s failed: the authorization is "%s"; a new order is needed.', $authorization->domain, $authorization->status));
                    }
                    $this->wait(null, $elapsed, 'authorization of '.$authorization->domain);
                }
            }
        } finally {
            foreach ($published as [$domain, $value]) {
                try {
                    $this->dns01Solver?->cleanup($domain, $value);
                } catch (\Throwable) {
                    // A leftover TXT record is harmless; don't mask the real outcome.
                }
            }
        }
    }

    /**
     * Polls while the order is in one of $waitingStates.
     *
     * @param list<string> $waitingStates
     */
    private function poll(Order $order, array $waitingStates, int &$elapsed): Order
    {
        while (\in_array($order->status, $waitingStates, true)) {
            if ($elapsed >= $this->timeoutSeconds) {
                throw new OrderStillPending($order);
            }
            $this->wait($order->retryAfter, $elapsed, null);
            $order = $this->acme->order($order->url);
        }

        return $order;
    }

    private function wait(?int $retryAfter, int &$elapsed, ?string $what): void
    {
        if (null !== $what && $elapsed >= $this->timeoutSeconds) {
            throw new AcmeException(\sprintf('Timed out after %ds waiting for the %s.', $this->timeoutSeconds, $what));
        }
        $seconds = max(1, min($retryAfter ?? $this->pollSeconds, 60));
        $this->clock->sleep($seconds);
        $elapsed += $seconds;
    }
}
