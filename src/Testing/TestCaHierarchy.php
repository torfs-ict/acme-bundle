<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Testing;

use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;
use TorfsIct\Acme\Tls\ChainVerifier;

/**
 * A root, an intermediate it signed, and leaves the intermediate signs with
 * an Authority Information Access "CA Issuers" URL pointing at it - what a
 * public CA hands out, for testing chains that leave the intermediate out.
 */
final class TestCaHierarchy
{
    public const string INTERMEDIATE_URL = 'http://ca.test/intermediate.crt';

    private static ?self $instance = null;

    private ?string $rootFile = null;

    private function __construct(
        public readonly string $rootPem,
        public readonly string $intermediatePem,
        private readonly \OpenSSLCertificate $intermediate,
        private readonly \OpenSSLAsymmetricKey $intermediateKey,
    ) {
    }

    public static function get(): self
    {
        if (null === self::$instance) {
            $rootKey = OpenSsl::generateKey(KeyType::Ec256);
            $root = openssl_csr_sign(self::csr('Hierarchy Root', $rootKey), null, $rootKey, 3650, self::options('v3_ca'), 1);
            \assert($root instanceof \OpenSSLCertificate);
            $intermediateKey = OpenSsl::generateKey(KeyType::Ec256);
            $intermediate = openssl_csr_sign(self::csr('Hierarchy Intermediate', $intermediateKey), $root, $rootKey, 3650, self::options('v3_intermediate'), 2);
            \assert($intermediate instanceof \OpenSSLCertificate);
            self::$instance = new self(self::export($root), self::export($intermediate), $intermediate, $intermediateKey);
        }

        return self::$instance;
    }

    /**
     * @param non-empty-list<string> $domains
     *
     * @return array{string, string} [leaf PEM, private key PEM]
     */
    public function issue(array $domains): array
    {
        $key = OpenSsl::generateKey(KeyType::Ec256);
        $leaf = openssl_csr_sign(self::csr($domains[0], $key), $this->intermediate, $this->intermediateKey, 90, self::options('v3_leaf', 'subjectAltName = '.implode(',', array_map(static fn (string $d): string => 'DNS:'.$d, $domains))), random_int(3, \PHP_INT_MAX));
        \assert($leaf instanceof \OpenSSLCertificate);

        return [self::export($leaf), OpenSsl::exportKey($key)];
    }

    /** The intermediate as a CA publishes it at its AIA URL: DER. */
    public function intermediateDer(): string
    {
        $base64 = preg_replace('/-----[A-Z ]+-----|\s/', '', $this->intermediatePem);
        \assert(\is_string($base64));

        return (string) base64_decode($base64, true);
    }

    /** Trusts this hierarchy's root only. */
    public function chainVerifier(): ChainVerifier
    {
        if (null === $this->rootFile) {
            $file = tempnam(sys_get_temp_dir(), 'acme-test-root-');
            \assert(\is_string($file));
            file_put_contents($file, $this->rootPem);
            register_shutdown_function(static fn (): bool => @unlink($file));
            $this->rootFile = $file;
        }

        return new ChainVerifier($this->rootFile);
    }

    private static function csr(string $commonName, \OpenSSLAsymmetricKey $key): \OpenSSLCertificateSigningRequest
    {
        $csr = openssl_csr_new(['commonName' => $commonName], $key, self::options(''));
        \assert($csr instanceof \OpenSSLCertificateSigningRequest);

        return $csr;
    }

    /**
     * @return array<string, string>
     */
    private static function options(string $extensions, string $leafExtensions = ''): array
    {
        $file = tempnam(sys_get_temp_dir(), 'acme-test-hierarchy-');
        \assert(\is_string($file));
        $url = self::INTERMEDIATE_URL;
        file_put_contents($file, <<<CNF
            [req]
            distinguished_name = req_dn
            [req_dn]
            [v3_ca]
            basicConstraints = critical,CA:true
            keyUsage = critical,keyCertSign,cRLSign
            subjectKeyIdentifier = hash
            [v3_intermediate]
            basicConstraints = critical,CA:true,pathlen:0
            keyUsage = critical,keyCertSign,cRLSign
            subjectKeyIdentifier = hash
            authorityKeyIdentifier = keyid
            [v3_leaf]
            basicConstraints = CA:false
            keyUsage = critical,digitalSignature
            extendedKeyUsage = serverAuth
            authorityKeyIdentifier = keyid
            authorityInfoAccess = caIssuers;URI:{$url}
            {$leafExtensions}
            CNF);
        register_shutdown_function(static fn (): bool => @unlink($file));

        return array_filter(['config' => $file, 'x509_extensions' => $extensions, 'digest_alg' => 'sha256']);
    }

    private static function export(\OpenSSLCertificate $certificate): string
    {
        openssl_x509_export($certificate, $pem);
        \assert(\is_string($pem));

        return $pem;
    }
}
