<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

use Composer\CaBundle\CaBundle;

/**
 * Connects to a TLS endpoint and reports the certificate it serves.
 *
 * Verification uses composer/ca-bundle's CA file explicitly: a static PHP's
 * OpenSSL doesn't know where the host keeps its trust store.
 */
final readonly class TlsProbe implements CertificateProbe
{
    public function __construct(
        private float $timeoutSeconds = 10.0,
        private ?string $caFile = null,
    ) {
    }

    public function probe(string $host, ?string $connectTo = null, int $port = 443): ProbeResult
    {
        $address = $connectTo ?? $host;

        [$certificate, $error] = $this->connect($host, $address, $port, verify: true);
        if (null !== $certificate) {
            return new ProbeResult($host, $address, $certificate, true, null);
        }

        // Still show what's served when it doesn't verify (expired, wrong name, self-signed...).
        [$certificate, $unverifiedError] = $this->connect($host, $address, $port, verify: false);

        return new ProbeResult($host, $address, $certificate, false, $error ?? $unverifiedError);
    }

    /**
     * @return array{?Certificate, ?string}
     */
    private function connect(string $host, string $address, int $port, bool $verify): array
    {
        $context = stream_context_create(['ssl' => [
            'peer_name' => $host,
            'SNI_enabled' => true,
            'verify_peer' => $verify,
            'verify_peer_name' => $verify,
            'allow_self_signed' => !$verify,
            'capture_peer_cert' => true,
            'cafile' => $this->caFile ?? CaBundle::getBundledCaBundlePath(),
        ]]);

        $errors = [];
        set_error_handler(static function (int $errno, string $message) use (&$errors): bool {
            $errors[] = preg_replace('/^stream_socket_client\(\): /', '', $message) ?? $message;

            return true;
        });
        try {
            $target = str_contains($address, ':') && !str_starts_with($address, '[') ? '['.$address.']' : $address;
            $socket = stream_socket_client(\sprintf('ssl://%s:%d', $target, $port), $errno, $errstr, $this->timeoutSeconds, \STREAM_CLIENT_CONNECT, $context);
        } finally {
            restore_error_handler();
        }

        if (false === $socket) {
            // The warnings carry the useful part ("certificate verify failed",
            // "peer name mismatch"); $errstr is often just "Unknown error".
            $useful = array_filter($errors, static fn (string $error): bool => !str_starts_with($error, 'Failed to enable crypto') && !str_contains($error, '(Unknown error)'));
            $message = [] !== $useful ? implode('; ', array_unique($useful)) : (\is_string($errstr) ? $errstr : '');
            $message = trim(str_replace(["SSL operation failed with code 1. OpenSSL Error messages:\n", "\n"], ['', ' '], $message));

            return [null, \sprintf('%s:%d: %s', $address, $port, '' !== $message ? $message : 'connection failed')];
        }

        $options = stream_context_get_options($socket);
        fclose($socket);
        $peer = \is_array($options['ssl'] ?? null) ? ($options['ssl']['peer_certificate'] ?? null) : null;
        if (!$peer instanceof \OpenSSLCertificate || !openssl_x509_export($peer, $pem) || !\is_string($pem)) {
            // A completed TLS handshake with capture_peer_cert always yields the peer certificate.
            return [null, \sprintf('%s:%d: no certificate was presented', $address, $port)]; // @codeCoverageIgnore
        }

        return [Certificate::fromPem($pem), null];
    }
}
