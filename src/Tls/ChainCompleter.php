<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Crypto\OpenSsl;

/**
 * Completes a chain a CA handed out without its intermediate, the way a
 * browser copes with one: by fetching each missing issuer from the "CA
 * Issuers" URL in the certificate's Authority Information Access extension.
 * Some CAs do this (leaf and a cross-signed root, no intermediate).
 *
 * It only ever adds certificates, and only keeps them when the result then
 * verifies: whether a chain is good enough to install stays ChainVerifier's
 * call, against the same roots.
 */
final readonly class ChainCompleter
{
    /** Issuers to fetch at most: leaf → intermediate → another intermediate → ... */
    private const int MAX_FETCHES = 3;

    public function __construct(
        private HttpClientInterface $http,
        private ChainVerifier $verifier,
    ) {
    }

    public function complete(string $chainPem): CompletedChain
    {
        $problem = $this->verifier->problem($chainPem);
        if (null === $problem) {
            return new CompletedChain($chainPem, null);
        }

        $certificates = Certificate::splitChain($chainPem);
        $fetchedFrom = [];
        $current = $certificates[0] ?? null;
        for ($i = 0; null !== $current && $i < self::MAX_FETCHES; ++$i) {
            $url = self::caIssuersUrl($current);
            $issuer = null === $url ? null : $this->fetch($url);
            if (null === $url || null === $issuer || \in_array($issuer, $certificates, true)) {
                break;
            }
            // Right after the certificate it issued: leaf, intermediate(s), then what the CA sent.
            array_splice($certificates, $i + 1, 0, [$issuer]);
            $fetchedFrom[] = $url;
            $completed = implode('', $certificates);
            if (null === $this->verifier->problem($completed)) {
                return new CompletedChain($completed, null, $fetchedFrom);
            }
            $current = $issuer;
        }

        return new CompletedChain($chainPem, $problem);
    }

    private static function caIssuersUrl(string $certificatePem): ?string
    {
        $data = openssl_x509_parse($certificatePem);
        $aia = \is_array($data) && \is_array($data['extensions'] ?? null) ? $data['extensions']['authorityInfoAccess'] ?? null : null;

        return \is_string($aia) && 1 === preg_match('#CA Issuers - URI:(https?://\S+)#', $aia, $matches) ? $matches[1] : null;
    }

    /**
     * The issuer as PEM; CAs publish it as DER, sometimes as PEM. Null when it
     * can't be had - the chain then stays as it was.
     */
    private function fetch(string $url): ?string
    {
        try {
            $body = $this->http->request('GET', $url, ['timeout' => 10])->getContent();
        } catch (ExceptionInterface) {
            return null;
        }
        $pem = str_starts_with(ltrim($body), '-----BEGIN CERTIFICATE-----')
            ? $body
            : "-----BEGIN CERTIFICATE-----\n".chunk_split(base64_encode($body), 64, "\n")."-----END CERTIFICATE-----\n";
        $certificate = @openssl_x509_read($pem);
        if (false === $certificate) {
            return null;
        }
        if (!openssl_x509_export($certificate, $normalized) || !\is_string($normalized)) {
            throw new \RuntimeException('Could not export a certificate just read: '.OpenSsl::lastError()); // @codeCoverageIgnore
        }

        return $normalized;
    }
}
