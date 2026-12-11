<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

use Composer\CaBundle\CaBundle;

/**
 * Checks that a chain leads from its leaf to a trusted root using only the
 * certificates in it, the way curl or Cloudflare's origin check do: they
 * don't fetch a missing intermediate, so an incomplete chain fails for them
 * even when a browser copes.
 */
final readonly class ChainVerifier
{
    public function __construct(
        private ?string $caFile = null,
    ) {
    }

    /**
     * @return string|null why the chain doesn't verify, or null when it does
     */
    public function problem(string $chainPem): ?string
    {
        $certificates = Certificate::splitChain($chainPem);
        $leaf = array_shift($certificates);
        if (null === $leaf) {
            return 'the chain holds no certificate';
        }

        $untrusted = null;
        if ([] !== $certificates) {
            $untrusted = tempnam(sys_get_temp_dir(), 'acme-chain-');
            if (false === $untrusted || false === file_put_contents($untrusted, implode('', $certificates))) {
                throw new \RuntimeException('Could not write the chain to a temporary file to verify it.'); // @codeCoverageIgnore
            }
        }
        try {
            $verified = openssl_x509_checkpurpose($leaf, \X509_PURPOSE_SSL_SERVER, [$this->caFile ?? CaBundle::getBundledCaBundlePath()], $untrusted);
        } finally {
            if (null !== $untrusted) {
                @unlink($untrusted);
            }
        }
        if (true === $verified) {
            return null;
        }

        return \sprintf('the chain doesn\'t lead to a trusted root (the leaf is issued by "%s"): it is incomplete, or the CA isn\'t publicly trusted', Certificate::fromPem($leaf)->issuer);
    }
}
