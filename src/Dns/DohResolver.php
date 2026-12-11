<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Dns;

use Symfony\Contracts\HttpClient\Exception\ExceptionInterface as HttpException;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Util\ApiException;
use TorfsIct\Acme\Util\Data;

/**
 * DNS-over-HTTPS lookups (JSON API). Used instead of dns_get_record(), which
 * a musl-based static PHP may not have, and gives the public view of a zone.
 */
final readonly class DohResolver
{
    public function __construct(
        private HttpClientInterface $http,
        private string $endpoint = 'https://cloudflare-dns.com/dns-query',
    ) {
    }

    /**
     * @return list<string> the record data, unquoted for TXT records
     */
    public function query(string $name, string $type): array
    {
        $typeCode = self::typeCode($type);
        try {
            $response = $this->http->request('GET', $this->endpoint, [
                'query' => ['name' => $name, 'type' => $type],
                'headers' => ['Accept' => 'application/dns-json'],
            ]);
            $status = $response->getStatusCode();
            $body = $response->getContent(false);
            if ($status >= 400) {
                throw new ApiException(\sprintf('DNS-over-HTTPS %s %s: HTTP %d', $type, $name, $status), $status);
            }

            $records = [];
            foreach (Data::mapList(Data::decodeJson($body, 'DNS-over-HTTPS'), 'Answer', 'DNS-over-HTTPS') as $answer) {
                // Answers include the CNAME chain; keep only the type asked for.
                if (\is_int($answer['type'] ?? null) && $answer['type'] !== $typeCode) {
                    continue;
                }
                $value = Data::string($answer, 'data', 'DNS-over-HTTPS');
                $records[] = 'TXT' === $type ? self::unquoteTxt($value) : rtrim($value, '.');
            }
        } catch (HttpException|\UnexpectedValueException $e) {
            throw new ApiException(\sprintf('DNS-over-HTTPS %s %s failed: %s', $type, $name, $e->getMessage()), 0, $e);
        }

        return $records;
    }

    private static function typeCode(string $type): int
    {
        return match ($type) {
            'A' => 1,
            'CNAME' => 5,
            'TXT' => 16,
            'AAAA' => 28,
            'CAA' => 257,
            default => throw new \InvalidArgumentException(\sprintf('Unsupported record type %s.', $type)),
        };
    }

    private static function unquoteTxt(string $value): string
    {
        // Long TXT values come back as several quoted strings: "abc" "def".
        if (preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $value, $matches) > 0) {
            return implode('', array_map(stripslashes(...), $matches[1]));
        }

        return $value;
    }
}
