<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

use TorfsIct\Acme\Tls\Certificate;

/**
 * Which of the chains a CA offers (RFC 8555 §7.4.2) to take: the one whose
 * topmost certificate is the named root, or was issued by it - certbot's
 * --preferred-chain, e.g. "ISRG Root X1".
 */
final class PreferredChain
{
    public static function matches(string $pem, string $preferred): bool
    {
        $certificates = Certificate::splitChain($pem);
        $top = end($certificates);
        $data = false === $top ? false : openssl_x509_parse($top);
        if (false === $data) {
            return false;
        }

        foreach (['issuer', 'subject'] as $key) {
            $name = $data[$key] ?? null;
            $commonName = \is_array($name) ? $name['CN'] ?? null : null;
            foreach (\is_array($commonName) ? $commonName : [$commonName] as $candidate) {
                if (\is_string($candidate) && 0 === strcasecmp(trim($candidate), trim($preferred))) {
                    return true;
                }
            }
        }

        return false;
    }
}
