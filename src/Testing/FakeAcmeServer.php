<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Acme\Base64Url;

/**
 * Just enough of an ACME server, behind MockHttpClient, to drive the client
 * through orders: pre-validated or dns-01 authorizations, and an order that
 * stays "processing" for a configurable number of polls (OV validation).
 * Failures can be configured, or queued as raw responses per path.
 */
final class FakeAcmeServer
{
    public const string BASE = 'https://acme.test';

    /** Authorization status new orders get: "valid" (pre-validated) or "pending". */
    public string $authorizationStatus = 'valid';

    /** How many polls a finalized order stays "processing". */
    public int $processingPolls = 0;

    /** What answering a dns-01 challenge turns the authorization into. */
    public string $challengeOutcome = 'valid';

    /** What a finalized order ends up as: "valid", or e.g. "invalid" (with an error). */
    public string $finalizedStatus = 'valid';

    /** Hands back the certificate of the previous order instead of a new one, as some CAs' test environments do. */
    public bool $reissuePrevious = false;

    /** @var list<string> domains every order also has an already-valid authorization for */
    public array $validAuthorizations = [];

    /** The problem type newOrder answers an order that replaces a certificate with, or null to accept it. */
    public ?string $rejectReplaces = null;

    /** @var list<string> alternate chains (RFC 8555 §7.4.2): the certificates each one has after the leaf */
    public array $alternateChains = [];

    /** Retry-After header on order responses. */
    public ?string $retryAfter = null;

    public bool $externalAccountRequired = true;
    public bool $ari = true;

    /** @var list<string> issuer domain names the directory lists for CAA (meta.caaIdentities) */
    public array $caaIdentities = [];

    /** @var array<string, string> profiles the directory lists (meta.profiles), name => description */
    public array $profiles = [];

    /** @var list<string> "METHOD path" of every request */
    public array $requests = [];

    /** @var list<array<array-key, mixed>> decoded payloads sent to newOrder */
    public array $newOrderPayloads = [];

    public int $accountsCreated = 0;

    /** @var list<string> ARI certIDs the server knows (it issued them); others get a 404 */
    public array $knownCertIds = [];

    /** @var array<int, array{status: string, domains: list<string>, authz: string, polls: int, cert: ?string}> */
    private array $orders = [];

    /** @var array<string, list<MockResponse>> responses served, once each, for a path before the fake's own */
    private array $queued = [];

    private int $nonce = 0;

    public function client(): MockHttpClient
    {
        return new MockHttpClient(fn (string $method, string $url, array $options): MockResponse => $this->handle($method, $url, $options), self::BASE);
    }

    public function directoryUrl(): string
    {
        return self::BASE.'/directory';
    }

    public function queue(string $path, MockResponse $response): void
    {
        $this->queued[$path][] = $response;
    }

    public function queueProblem(string $path, string $type, int $status = 400, ?string $retryAfter = null): void
    {
        $this->queue($path, $this->problem($type, 'queued '.$type, $status, null === $retryAfter ? [] : ['Retry-After' => $retryAfter]));
    }

    /**
     * @param array<array-key, mixed> $options
     */
    private function handle(string $method, string $url, array $options): MockResponse
    {
        $path = (string) parse_url($url, \PHP_URL_PATH);
        $this->requests[] = $method.' '.$path;
        $payload = $this->payload($options);

        $queued = $this->queued[$path] ?? [];
        if ([] !== $queued) {
            $this->queued[$path] = \array_slice($queued, 1);

            return $queued[0];
        }

        return match (true) {
            '/directory' === $path => $this->json([
                'newNonce' => self::BASE.'/nonce',
                'newAccount' => self::BASE.'/new-account',
                'newOrder' => self::BASE.'/new-order',
                'meta' => ['externalAccountRequired' => $this->externalAccountRequired] + ([] === $this->profiles ? [] : ['profiles' => $this->profiles]) + ([] === $this->caaIdentities ? [] : ['caaIdentities' => $this->caaIdentities]),
            ] + ($this->ari ? ['renewalInfo' => self::BASE.'/renewal-info'] : [])),
            '/nonce' === $path => new MockResponse('', ['http_code' => 200, 'response_headers' => ['Replay-Nonce' => 'nonce-'.++$this->nonce]]),
            '/new-account' === $path => $this->newAccount($payload),
            '/new-order' === $path => $this->newOrder($payload),
            str_starts_with($path, '/renewal-info/') => \in_array(substr($path, \strlen('/renewal-info/')), $this->knownCertIds, true)
                ? $this->json(['suggestedWindow' => ['start' => '2030-01-01T00:00:00Z', 'end' => '2030-01-02T00:00:00Z']])
                : new MockResponse('', ['http_code' => 404]),
            1 === preg_match('#^/order/(\d+)$#', $path, $m) => $this->order((int) $m[1]),
            1 === preg_match('#^/authz/(\d+)$#', $path, $m) => $this->json($this->authorization((int) $m[1])),
            str_starts_with($path, '/authz-valid/') => $this->json(['status' => 'valid', 'identifier' => ['type' => 'dns', 'value' => substr($path, \strlen('/authz-valid/'))], 'challenges' => []]),
            1 === preg_match('#^/chall/(\d+)$#', $path, $m) => $this->challenge((int) $m[1]),
            1 === preg_match('#^/finalize/(\d+)$#', $path, $m) => $this->finalize((int) $m[1], $payload),
            1 === preg_match('#^/cert/(\d+)$#', $path, $m) => new MockResponse((string) $this->orders[(int) $m[1]]['cert'].TestCa::get()->pem, ['response_headers' => [
                'Replay-Nonce: nonce-'.++$this->nonce,
                ...array_map(static fn (int $n): string => \sprintf('Link: <%s/cert/%d/alt/%d>;rel="alternate"', self::BASE, $m[1], $n), array_keys($this->alternateChains)),
            ]]),
            1 === preg_match('#^/cert/(\d+)/alt/(\d+)$#', $path, $m) && isset($this->alternateChains[(int) $m[2]]) => new MockResponse((string) $this->orders[(int) $m[1]]['cert'].$this->alternateChains[(int) $m[2]], ['response_headers' => ['Replay-Nonce' => 'nonce-'.++$this->nonce]]),
            default => new MockResponse('{"type":"urn:ietf:params:acme:error:malformed","detail":"unknown path"}', ['http_code' => 404]),
        };
    }

    /**
     * @param array<array-key, mixed>|null $payload
     */
    private function newAccount(?array $payload): MockResponse
    {
        if ($this->externalAccountRequired && !isset($payload['externalAccountBinding'])) {
            return $this->problem('externalAccountRequired', 'EAB required', 400);
        }
        ++$this->accountsCreated;

        return $this->json(['status' => 'valid'], 201, ['Location' => self::BASE.'/account/1']);
    }

    /**
     * @param array<array-key, mixed>|null $payload
     */
    private function newOrder(?array $payload): MockResponse
    {
        $this->newOrderPayloads[] = $payload ?? [];
        if (null !== $this->rejectReplaces && isset($payload['replaces'])) {
            return $this->problem($this->rejectReplaces, 'the CA refused replaces', 409);
        }
        $domains = [];
        foreach (\is_array($payload['identifiers'] ?? null) ? $payload['identifiers'] : [] as $identifier) {
            $domains[] = \is_array($identifier) && \is_string($identifier['value'] ?? null) ? $identifier['value'] : '';
        }
        $id = \count($this->orders) + 1;
        $this->orders[$id] = [
            'status' => 'valid' === $this->authorizationStatus ? 'ready' : 'pending',
            'domains' => $domains,
            'authz' => $this->authorizationStatus,
            'polls' => 0,
            'cert' => null,
        ];

        return $this->json($this->orderBody($id), 201, ['Location' => self::BASE.'/order/'.$id]);
    }

    private function order(int $id): MockResponse
    {
        $order = $this->orders[$id];
        if ('processing' === $order['status'] && ++$order['polls'] > $this->processingPolls) {
            $order['status'] = $this->finalizedStatus;
        }
        if ('pending' === $order['status'] && 'valid' === $order['authz']) {
            $order['status'] = 'ready';
        }
        $this->orders[$id] = $order;

        return $this->json($this->orderBody($id), 200, null === $this->retryAfter ? [] : ['Retry-After' => $this->retryAfter]);
    }

    /**
     * @return array<string, mixed>
     */
    private function authorization(int $id): array
    {
        return [
            'status' => $this->orders[$id]['authz'],
            'identifier' => ['type' => 'dns', 'value' => $this->orders[$id]['domains'][0]],
            'challenges' => [['type' => 'dns-01', 'url' => self::BASE.'/chall/'.$id, 'token' => 'token-'.$id, 'status' => 'pending']],
        ];
    }

    private function challenge(int $id): MockResponse
    {
        $order = $this->orders[$id];
        $order['authz'] = $this->challengeOutcome;
        $this->orders[$id] = $order;

        return $this->json(['type' => 'dns-01', 'status' => 'valid', 'url' => self::BASE.'/chall/'.$id, 'token' => 'token-'.$id]);
    }

    /**
     * @param array<array-key, mixed>|null $payload
     */
    private function finalize(int $id, ?array $payload): MockResponse
    {
        $csr = \is_string($payload['csr'] ?? null) ? $payload['csr'] : '';
        $pem = "-----BEGIN CERTIFICATE REQUEST-----\n".chunk_split(base64_encode(Base64Url::decode($csr)), 64)."-----END CERTIFICATE REQUEST-----\n";
        $order = $this->orders[$id];
        $previous = $this->orders[$id - 1]['cert'] ?? null;
        $order['cert'] = $this->reissuePrevious && \is_string($previous) ? $previous : TestCa::get()->signCsr($pem, $order['domains']);
        $order['status'] = 0 === $this->processingPolls ? $this->finalizedStatus : 'processing';
        $this->orders[$id] = $order;

        return $this->json($this->orderBody($id));
    }

    /**
     * @return array<string, mixed>
     */
    private function orderBody(int $id): array
    {
        $order = $this->orders[$id];

        return [
            'status' => $order['status'],
            'identifiers' => array_map(static fn (string $d): array => ['type' => 'dns', 'value' => $d], $order['domains']),
            'authorizations' => [self::BASE.'/authz/'.$id, ...array_map(static fn (string $d): string => self::BASE.'/authz-valid/'.$d, $this->validAuthorizations)],
            'finalize' => self::BASE.'/finalize/'.$id,
        ] + match ($order['status']) {
            'valid' => ['certificate' => self::BASE.'/cert/'.$id],
            'invalid' => ['error' => ['type' => 'urn:ietf:params:acme:error:caa', 'detail' => 'CAA records forbid the CA from issuing']],
            default => [],
        };
    }

    /**
     * @param array<array-key, mixed> $options
     *
     * @return array<array-key, mixed>|null
     */
    private function payload(array $options): ?array
    {
        $body = $options['body'] ?? null;
        if (!\is_string($body) || '' === $body) {
            return null;
        }
        $jws = json_decode($body, true);
        if (!\is_array($jws) || !\is_string($jws['payload'] ?? null) || '' === $jws['payload']) {
            return null;
        }
        $payload = json_decode(Base64Url::decode($jws['payload']), true);

        return \is_array($payload) ? $payload : null;
    }

    /**
     * @param array<string, mixed>  $data
     * @param array<string, string> $headers
     */
    private function json(array $data, int $status = 200, array $headers = []): MockResponse
    {
        return new MockResponse(json_encode($data, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES), [
            'http_code' => $status,
            'response_headers' => ['Content-Type' => 'application/json', 'Replay-Nonce' => 'nonce-'.++$this->nonce] + $headers,
        ]);
    }

    /**
     * @param array<string, string> $headers
     */
    private function problem(string $type, string $detail, int $status, array $headers = []): MockResponse
    {
        return new MockResponse(json_encode(['type' => 'urn:ietf:params:acme:error:'.$type, 'detail' => $detail], \JSON_THROW_ON_ERROR), [
            'http_code' => $status,
            'response_headers' => ['Content-Type' => 'application/problem+json', 'Replay-Nonce' => 'nonce-'.++$this->nonce] + $headers,
        ]);
    }
}
