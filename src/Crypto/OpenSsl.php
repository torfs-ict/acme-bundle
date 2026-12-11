<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Crypto;

/**
 * Thin wrappers around ext-openssl that always pass an explicit config file.
 *
 * A static PHP build (static-php-cli) bakes in an OPENSSLDIR that usually
 * doesn't exist on the host, and openssl_pkey_new()/openssl_csr_new() then
 * fail or warn. Handing them a minimal config of our own sidesteps that.
 */
final class OpenSsl
{
    private const string BASE_CONFIG = "[req]\ndefault_bits = 2048\ndistinguished_name = req_dn\n\n[req_dn]\n";

    private static ?string $configFile = null;

    public static function generateKey(KeyType $type): \OpenSSLAsymmetricKey
    {
        $options = ['config' => self::configFile()] + match ($type) {
            KeyType::Rsa2048 => ['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048],
            KeyType::Rsa3072 => ['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072],
            KeyType::Rsa4096 => ['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 4096],
            KeyType::Ec256 => ['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'],
            KeyType::Ec384 => ['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1'],
        };

        $key = openssl_pkey_new($options);
        if (false === $key) {
            // Only fails on a broken OpenSSL build: every KeyType maps to valid parameters.
            throw new \RuntimeException('Could not generate a private key: '.self::lastError()); // @codeCoverageIgnore
        }

        return $key;
    }

    public static function loadKey(string $pem): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_private($pem);
        if (false === $key) {
            throw new \RuntimeException('Could not read the private key: '.self::lastError());
        }

        return $key;
    }

    public static function exportKey(\OpenSSLAsymmetricKey $key): string
    {
        if (!openssl_pkey_export($key, $pem, null, ['config' => self::configFile()]) || !\is_string($pem)) {
            // Exporting a key that was loaded or generated fine doesn't fail.
            throw new \RuntimeException('Could not export the private key: '.self::lastError()); // @codeCoverageIgnore
        }

        return $pem;
    }

    /**
     * A DER-encoded CSR for $domains: the first one is the common name, all
     * of them go in the subjectAltName (which is what CAs actually validate).
     *
     * @param non-empty-list<string> $domains
     */
    public static function createCsr(\OpenSSLAsymmetricKey $key, array $domains): string
    {
        $sans = implode(',', array_map(static fn (string $domain): string => 'DNS:'.$domain, $domains));
        $config = self::writeTempConfig(self::BASE_CONFIG."\n[v3_req]\nsubjectAltName = {$sans}\n");

        try {
            $csr = openssl_csr_new(['commonName' => $domains[0]], $key, [
                'config' => $config,
                'req_extensions' => 'v3_req',
                'digest_alg' => 'sha256',
            ]);
            if (!$csr instanceof \OpenSSLCertificateSigningRequest) {
                throw new \RuntimeException('Could not create a CSR: '.self::lastError());
            }
            if (!openssl_csr_export($csr, $pem) || !\is_string($pem)) {
                // Exporting a CSR that was just created doesn't fail.
                throw new \RuntimeException('Could not export the CSR: '.self::lastError()); // @codeCoverageIgnore
            }
        } finally {
            @unlink($config);
        }

        return self::pemToDer($pem);
    }

    public static function pemToDer(string $pem): string
    {
        $body = preg_replace('/-----(BEGIN|END) [A-Z ]+-----|\s+/', '', $pem) ?? '';
        $der = base64_decode($body, true);
        if (false === $der || '' === $der) {
            throw new \InvalidArgumentException('Invalid PEM data.');
        }

        return $der;
    }

    public static function lastError(): string
    {
        $errors = [];
        while (false !== ($error = openssl_error_string())) {
            $errors[] = $error;
        }

        return [] === $errors ? 'unknown OpenSSL error' : implode('; ', $errors);
    }

    private static function configFile(): string
    {
        if (null === self::$configFile || !is_file(self::$configFile)) {
            self::$configFile = self::writeTempConfig(self::BASE_CONFIG);
            // The callback runs at shutdown, after coverage has been collected.
            register_shutdown_function(static function (string $file): void {
                @unlink($file); // @codeCoverageIgnore
            }, self::$configFile);
        }

        return self::$configFile;
    }

    private static function writeTempConfig(string $contents): string
    {
        $file = tempnam(sys_get_temp_dir(), 'acme-openssl-');
        if (false === $file || false === file_put_contents($file, $contents)) {
            // tempnam() falls back to the system temp dir, so this needs a full or read-only disk.
            throw new \RuntimeException('Could not write a temporary OpenSSL config file.'); // @codeCoverageIgnore
        }

        return $file;
    }
}
