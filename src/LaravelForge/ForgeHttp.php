<?php

declare(strict_types=1);

namespace TorfsIct\Acme\LaravelForge;

use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpException;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Util\ApiException;
use TorfsIct\Acme\Util\Data;

/**
 * Requests to one Forge API (the organization one or the legacy v1 one),
 * with the token as bearer: an HTTP error, a transport failure or a body
 * that doesn't parse all come out as an ApiException naming the request.
 *
 * @internal
 */
final readonly class ForgeHttp
{
    public function __construct(
        private HttpClientInterface $http,
        #[\SensitiveParameter]
        private string $token,
        private string $baseUrl,
    ) {
    }

    /**
     * Parsing happens in $read, so a malformed response fails like an HTTP
     * error does.
     *
     * @template T
     *
     * @param array<string, mixed>|null                   $json
     * @param array<string, mixed>                        $query
     * @param (\Closure(array<array-key, mixed>): T)|null $read
     *
     * @return ($read is null ? null : T)
     */
    public function request(string $method, string $path, ?array $json = null, array $query = [], ?\Closure $read = null): mixed
    {
        try {
            $response = $this->http->request($method, $this->baseUrl.$path, array_filter([
                'auth_bearer' => $this->token,
                'headers' => ['Accept' => 'application/json'],
                'json' => $json,
                'query' => $query,
            ], static fn (mixed $value): bool => null !== $value && [] !== $value));
            $status = $response->getStatusCode();
            $body = $response->getContent(false);

            if ($status >= 400) {
                $error = json_decode($body, true);
                $message = \is_array($error) && \is_string($error['message'] ?? null) ? $error['message'] : substr($body, 0, 300);
                throw new ApiException(\sprintf('Forge %s %s: HTTP %d: %s', $method, $path, $status, $message), $status);
            }

            return null === $read ? null : $read('' === trim($body) ? [] : Data::decodeJson($body, 'Forge '.$path));
        } catch (HttpException|\UnexpectedValueException $e) {
            throw new ApiException(\sprintf('Forge %s %s failed: %s', $method, $path, $e->getMessage()), 0, $e);
        }
    }
}
