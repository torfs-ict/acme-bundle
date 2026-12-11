<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * A MockHttpClient that answers with a fixed script of responses, in order,
 * and records each request for assertions.
 */
final class ScriptedHttpClient
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: string}> */
    public array $requests = [];

    /** @var list<MockResponse> */
    private array $responses;

    public function __construct(MockResponse ...$responses)
    {
        $this->responses = array_values($responses);
    }

    /**
     * @param array<array-key, mixed>|null $data
     */
    public static function json(?array $data, int $status = 200): MockResponse
    {
        return new MockResponse(json_encode($data, \JSON_THROW_ON_ERROR), [
            'http_code' => $status,
            'response_headers' => ['Content-Type' => 'application/json'],
        ]);
    }

    public function client(): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options): MockResponse {
            $headers = [];
            foreach (\is_array($options['normalized_headers'] ?? null) ? $options['normalized_headers'] : [] as $name => $lines) {
                $line = \is_array($lines) && \is_string($lines[0] ?? null) ? $lines[0] : '';
                $headers[(string) $name] = substr($line, strpos($line, ': ') + 2);
            }
            $this->requests[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => \is_string($options['body'] ?? null) ? $options['body'] : ''];

            return array_shift($this->responses) ?? throw new \LogicException(\sprintf('Unexpected request %s %s.', $method, $url));
        });
    }

    /**
     * "METHOD url" of every request, the query string decoded for readability.
     *
     * @return list<string>
     */
    public function calls(): array
    {
        return array_map(static fn (array $r): string => $r['method'].' '.urldecode($r['url']), $this->requests);
    }

    /**
     * @return array<array-key, mixed>
     */
    public function body(int $request): array
    {
        $body = json_decode($this->requests[$request]['body'], true, 512, \JSON_THROW_ON_ERROR);
        \assert(\is_array($body));

        return $body;
    }

    public function header(int $request, string $name): ?string
    {
        return $this->requests[$request]['headers'][strtolower($name)] ?? null;
    }
}
