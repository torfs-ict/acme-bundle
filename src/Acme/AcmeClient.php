<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpException;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use TorfsIct\Acme\Util\Data;

/**
 * The subset of RFC 8555 this app needs: accounts with External Account
 * Binding, orders (resumable by URL), dns-01 or pre-validated authorizations,
 * finalization, certificate download, plus ARI (RFC 9773) and profiles.
 */
final class AcmeClient
{
    // A CA can reject nonces several times in a row (Pebble does on purpose, 5% of them).
    private const int BAD_NONCE_RETRIES = 3;

    /** @var array<array-key, mixed>|null */
    private ?array $directory = null;
    private ?string $nonce = null;
    private ?string $accountUrl = null;

    public function __construct(
        private readonly HttpClientInterface $http,
        public readonly string $directoryUrl,
        private readonly AccountKey $accountKey,
    ) {
    }

    /**
     * Creates the account, or looks up the existing one for this key: newAccount
     * answers 200 with the same Location when the key is already registered.
     */
    public function registerAccount(string $email, ?string $eabKid = null, ?string $eabHmacKey = null): string
    {
        $url = $this->endpoint('newAccount');
        $payload = ['termsOfServiceAgreed' => true, 'contact' => ['mailto:'.$email]];
        if (null !== $eabKid && null !== $eabHmacKey) {
            $payload['externalAccountBinding'] = Jws::externalAccountBinding($this->accountKey, $eabKid, $eabHmacKey, $url);
        } elseif ($this->externalAccountRequired()) {
            throw new AcmeException(\sprintf('%s requires External Account Binding, but no EAB credentials are available.', $this->directoryUrl));
        }

        $response = $this->post($url, $payload, useJwk: true);
        $this->accountUrl = $this->location($response, 'newAccount');

        return $this->accountUrl;
    }

    public function useAccount(string $accountUrl): void
    {
        $this->accountUrl = $accountUrl;
    }

    /**
     * @param non-empty-list<string> $domains
     * @param string|null            $replaces ARI certID of the certificate this order replaces
     */
    public function newOrder(array $domains, ?string $replaces = null, ?string $profile = null): Order
    {
        $payload = ['identifiers' => array_map(static fn (string $domain): array => ['type' => 'dns', 'value' => $domain], $domains)];
        if (null !== $replaces) {
            $payload['replaces'] = $replaces;
        }
        if (null !== $profile) {
            $payload['profile'] = $profile;
        }

        $response = $this->post($this->endpoint('newOrder'), $payload);

        return Order::fromArray($this->location($response, 'newOrder'), $this->decode($response, 'newOrder'), $this->retryAfter($response));
    }

    public function order(string $url): Order
    {
        $response = $this->post($url, null);

        return Order::fromArray($url, $this->decode($response, 'order'), $this->retryAfter($response));
    }

    public function authorization(string $url): Authorization
    {
        return Authorization::fromArray($url, $this->decode($this->post($url, null), 'authorization'));
    }

    public function respondToChallenge(Challenge $challenge): void
    {
        $this->post($challenge->url, []);
    }

    /**
     * The TXT record value for a dns-01 challenge (RFC 8555 §8.4).
     */
    public function dns01Value(Challenge $challenge): string
    {
        if (null === $challenge->token) {
            throw new AcmeException('The dns-01 challenge has no token.');
        }

        return Base64Url::encode(hash('sha256', $challenge->token.'.'.$this->accountKey->thumbprint(), true));
    }

    /**
     * @param string $csrDer DER-encoded CSR
     */
    public function finalize(Order $order, string $csrDer): Order
    {
        $response = $this->post($order->finalize, ['csr' => Base64Url::encode($csrDer)]);

        return Order::fromArray($order->url, $this->decode($response, 'finalize'), $this->retryAfter($response));
    }

    /**
     * The PEM chain: leaf first, then the intermediates. With a preferred
     * chain, the first of the CA's alternates (Link rel="alternate") that
     * goes up to it, when the default doesn't; otherwise the default.
     */
    public function downloadCertificate(string $url, ?string $preferredChain = null): string
    {
        $response = $this->post($url, null, accept: 'application/pem-certificate-chain');
        $chain = $response->getContent();
        if (null === $preferredChain || PreferredChain::matches($chain, $preferredChain)) {
            return $chain;
        }

        foreach ($this->links($response, $url, 'alternate') as $alternate) {
            try {
                $candidate = $this->post($alternate, null, accept: 'application/pem-certificate-chain')->getContent();
            } catch (AcmeException|HttpException) {
                // One the CA can't hand out right now: the default still works.
                continue;
            }
            if (PreferredChain::matches($candidate, $preferredChain)) {
                return $candidate;
            }
        }

        return $chain;
    }

    /**
     * ARI's suggested window for a certificate, or null when the CA has no ARI
     * or doesn't know the certificate (a 404 for a cert another CA issued).
     */
    public function renewalInfo(string $certId): ?RenewalInfo
    {
        $base = $this->directory()['renewalInfo'] ?? null;
        if (!\is_string($base)) {
            return null;
        }

        try {
            $response = $this->http->request('GET', rtrim($base, '/').'/'.$certId);
            if (404 === $response->getStatusCode()) {
                return null;
            }
            $data = Data::decodeJson($response->getContent(), 'ARI renewalInfo');
        } catch (HttpException $e) {
            throw new AcmeException('ARI renewalInfo request failed: '.$e->getMessage(), previous: $e);
        }

        $window = Data::array($data, 'suggestedWindow', 'ARI renewalInfo');

        return new RenewalInfo(
            new \DateTimeImmutable(Data::string($window, 'start', 'ARI renewalInfo')),
            new \DateTimeImmutable(Data::string($window, 'end', 'ARI renewalInfo')),
            Data::optionalString($data, 'explanationURL', 'ARI renewalInfo'),
        );
    }

    /**
     * Whether the directory URL leads to an ACME directory: one listing the
     * resources every order needs. A URL that merely answers with JSON (some
     * other API, a health check) is not one.
     *
     * @throws AcmeException
     */
    public function checkDirectory(): void
    {
        $directory = $this->directory();
        $missing = array_values(array_filter(['newNonce', 'newAccount', 'newOrder'], static fn (string $name): bool => !\is_string($directory[$name] ?? null)));
        if ([] !== $missing) {
            throw new AcmeException(\sprintf('%s is not an ACME directory: it lists no %s.', $this->directoryUrl, implode(', ', $missing)));
        }
    }

    public function externalAccountRequired(): bool
    {
        $meta = $this->directory()['meta'] ?? [];

        return \is_array($meta) && true === ($meta['externalAccountRequired'] ?? false);
    }

    /**
     * The issuer domain names the CA recognises in CAA records (RFC 8555
     * §7.1.1, e.g. letsencrypt.org); empty when the directory lists none.
     *
     * @return list<string>
     */
    public function caaIdentities(): array
    {
        $meta = $this->directory()['meta'] ?? [];
        $identities = \is_array($meta) ? $meta['caaIdentities'] ?? [] : [];

        return \is_array($identities) ? array_values(array_filter($identities, \is_string(...))) : [];
    }

    /**
     * The profiles the CA offers (draft-ietf-acme-profiles), name => description;
     * empty when the directory lists none.
     *
     * @return array<string, string>
     */
    public function profiles(): array
    {
        $meta = $this->directory()['meta'] ?? [];
        $profiles = \is_array($meta) ? $meta['profiles'] ?? [] : [];
        if (!\is_array($profiles)) {
            return [];
        }

        $result = [];
        foreach ($profiles as $name => $description) {
            if (\is_string($name)) {
                $result[$name] = \is_string($description) ? $description : '';
            }
        }
        ksort($result);

        return $result;
    }

    /**
     * @return array<array-key, mixed>
     */
    private function directory(): array
    {
        if (null === $this->directory) {
            try {
                $this->directory = Data::decodeJson($this->http->request('GET', $this->directoryUrl)->getContent(), 'ACME directory');
            } catch (HttpException $e) {
                throw new AcmeException(\sprintf('Could not load the ACME directory %s: %s', $this->directoryUrl, $e->getMessage()), previous: $e);
            }
        }

        return $this->directory;
    }

    private function endpoint(string $name): string
    {
        return Data::string($this->directory(), $name, 'ACME directory '.$this->directoryUrl);
    }

    private function nonce(): string
    {
        if (null !== $this->nonce) {
            $nonce = $this->nonce;
            $this->nonce = null;

            return $nonce;
        }

        try {
            $response = $this->http->request('HEAD', $this->endpoint('newNonce'));
            $nonce = $response->getHeaders()['replay-nonce'][0] ?? null;
        } catch (HttpException $e) {
            throw new AcmeException('Could not get an ACME nonce: '.$e->getMessage(), previous: $e);
        }
        if (null === $nonce) {
            throw new AcmeException('The ACME server returned no Replay-Nonce.');
        }

        return $nonce;
    }

    /**
     * A signed POST; null payload means POST-as-GET. Retries a badNonce up to
     * three times, each with the fresh nonce from the error response, as
     * RFC 8555 §6.5 expects clients to.
     *
     * @param array<string, mixed>|null $payload
     */
    private function post(string $url, ?array $payload, bool $useJwk = false, string $accept = 'application/json', int $badNonceRetries = 0): ResponseInterface
    {
        if (!$useJwk && null === $this->accountUrl) {
            throw new \LogicException('No ACME account: call registerAccount() or useAccount() first.');
        }

        try {
            $response = $this->http->request('POST', $url, [
                'headers' => ['Content-Type' => 'application/jose+json', 'Accept' => $accept],
                'body' => json_encode(Jws::sign($this->accountKey, $payload, $url, $this->nonce(), $useJwk ? null : $this->accountUrl), \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES),
            ]);
            $status = $response->getStatusCode();
            $this->nonce = $response->getHeaders(false)['replay-nonce'][0] ?? null;

            if ($status >= 400) {
                $problem = json_decode($response->getContent(false), true);
                $exception = AcmeException::fromProblem(\is_array($problem) ? $problem : [], $status, 'ACME request to '.$url, $this->retryAfter($response));
                if ($badNonceRetries < self::BAD_NONCE_RETRIES && $exception->isType('badNonce')) {
                    return $this->post($url, $payload, $useJwk, $accept, $badNonceRetries + 1);
                }
                throw $exception;
            }
        } catch (HttpException $e) {
            throw new AcmeException(\sprintf('ACME request to %s failed: %s', $url, $e->getMessage()), previous: $e);
        }

        return $response;
    }

    /**
     * @return array<array-key, mixed>
     */
    private function decode(ResponseInterface $response, string $context): array
    {
        return Data::decodeJson($response->getContent(), 'ACME '.$context);
    }

    private function location(ResponseInterface $response, string $context): string
    {
        $location = $response->getHeaders()['location'][0] ?? null;
        if (null === $location) {
            throw new AcmeException(\sprintf('The ACME %s response has no Location header.', $context));
        }

        return $location;
    }

    /**
     * The targets of a response's Link headers with this relation (RFC 8288),
     * resolved against the request URL.
     *
     * @return list<string>
     */
    private function links(ResponseInterface $response, string $requestUrl, string $relation): array
    {
        $links = [];
        foreach ($response->getHeaders(false)['link'] ?? [] as $header) {
            preg_match_all('/<([^>]*)>([^,]*)/', $header, $matches, \PREG_SET_ORDER);
            foreach ($matches as [, $target, $parameters]) {
                if (1 !== preg_match('/;\s*rel\s*=\s*"?([^";]*)"?/i', $parameters, $rel) || !\in_array($relation, preg_split('/\s+/', strtolower(trim($rel[1]))) ?: [], true)) {
                    continue;
                }
                $links[] = str_starts_with($target, '/') ? preg_replace('#^(https?://[^/]+).*$#', '$1', $requestUrl).$target : $target;
            }
        }

        return $links;
    }

    private function retryAfter(ResponseInterface $response): ?int
    {
        // Without throwing: error responses (rateLimited) carry it too.
        $value = $response->getHeaders(false)['retry-after'][0] ?? null;
        if (null === $value) {
            return null;
        }
        if (ctype_digit($value)) {
            return (int) $value;
        }
        // An HTTP-date (RFC 9110 §5.6.7), always GMT.
        $date = \DateTimeImmutable::createFromFormat('D, d M Y H:i:s \G\M\T', $value, new \DateTimeZone('UTC'));

        return false === $date ? null : max(0, $date->getTimestamp() - time());
    }
}
