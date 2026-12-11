<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;
use TorfsIct\Acme\Tls\ChainVerifier;

/**
 * A throwaway CA that signs test certificates, with SANs and an authority key
 * identifier like real ones have.
 */
final class TestCa
{
    private static ?self $instance = null;

    private ?string $caFile = null;

    private function __construct(
        private readonly \OpenSSLAsymmetricKey $key,
        private readonly \OpenSSLCertificate $certificate,
        public readonly string $pem,
    ) {
    }

    public static function get(): self
    {
        if (null === self::$instance) {
            $key = OpenSsl::generateKey(KeyType::Ec256);
            $config = self::config('');
            $csrKey = $key;
            $csr = openssl_csr_new(['commonName' => 'Test CA'], $csrKey, ['config' => $config, 'digest_alg' => 'sha256']);
            \assert($csr instanceof \OpenSSLCertificateSigningRequest);
            $certificate = openssl_csr_sign($csr, null, $key, 3650, ['config' => $config, 'x509_extensions' => 'v3_ca', 'digest_alg' => 'sha256'], 1);
            \assert($certificate instanceof \OpenSSLCertificate);
            openssl_x509_export($certificate, $pem);
            \assert(\is_string($pem));
            @unlink($config);
            self::$instance = new self($key, $certificate, $pem);
        }

        return self::$instance;
    }

    /**
     * Verifies chains against this CA instead of the public roots.
     */
    public function chainVerifier(): ChainVerifier
    {
        if (null === $this->caFile) {
            $file = tempnam(sys_get_temp_dir(), 'acme-test-ca-');
            \assert(\is_string($file));
            file_put_contents($file, $this->pem);
            register_shutdown_function(static fn (): bool => @unlink($file));
            $this->caFile = $file;
        }

        return new ChainVerifier($this->caFile);
    }

    /**
     * @param non-empty-list<string> $domains
     *
     * @return array{string, string} [certificate PEM, private key PEM]
     */
    public function issue(array $domains, int $days = 90, ?int $serial = null): array
    {
        $key = OpenSsl::generateKey(KeyType::Ec256);

        return [$this->signCsr(self::csr(['commonName' => $domains[0]], $key), $domains, $days, $serial), OpenSsl::exportKey($key)];
    }

    /**
     * @param array<string, string|list<string>> $subject e.g. ['commonName' => ..., 'organizationName' => ...]
     * @param non-empty-list<string>             $domains
     *
     * @return string certificate PEM
     */
    public function issueWithSubject(array $subject, array $domains): string
    {
        return $this->signCsr(self::csr($subject, OpenSsl::generateKey(KeyType::Ec256)), $domains);
    }

    /**
     * @param list<string> $domains
     */
    public function signCsr(\OpenSSLCertificateSigningRequest|string $csr, array $domains, int $days = 90, ?int $serial = null): string
    {
        $config = self::config('subjectAltName = '.implode(',', array_map(static fn (string $d): string => 'DNS:'.$d, $domains)));
        $certificate = openssl_csr_sign($csr, $this->certificate, $this->key, $days, ['config' => $config, 'x509_extensions' => 'v3_leaf', 'digest_alg' => 'sha256'], $serial ?? random_int(1, \PHP_INT_MAX));
        @unlink($config);
        \assert($certificate instanceof \OpenSSLCertificate);
        openssl_x509_export($certificate, $pem);
        \assert(\is_string($pem));

        return $pem;
    }

    /**
     * @param array<string, string|list<string>> $subject
     */
    private static function csr(array $subject, \OpenSSLAsymmetricKey $key): \OpenSSLCertificateSigningRequest
    {
        $config = self::config('');
        $csr = openssl_csr_new($subject, $key, ['config' => $config, 'digest_alg' => 'sha256']);
        @unlink($config);
        \assert($csr instanceof \OpenSSLCertificateSigningRequest);

        return $csr;
    }

    private static function config(string $leafExtensions): string
    {
        $file = tempnam(sys_get_temp_dir(), 'acme-test-ca-');
        \assert(\is_string($file));
        file_put_contents($file, <<<CNF
            [req]
            default_bits = 2048
            distinguished_name = req_dn
            [req_dn]
            [v3_ca]
            basicConstraints = critical,CA:true
            subjectKeyIdentifier = hash
            [v3_leaf]
            basicConstraints = CA:false
            authorityKeyIdentifier = keyid
            {$leafExtensions}
            CNF);

        return $file;
    }
}
