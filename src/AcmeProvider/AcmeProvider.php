<?php

declare(strict_types=1);

namespace TorfsIct\Acme\AcmeProvider;

/**
 * A certificate authority reached over ACME, configured for one use: the
 * protocol itself is generic (TorfsIct\Acme\Acme); a provider says where its
 * directory is and how accounts are bound to the customer (External Account
 * Binding).
 *
 * Let's Encrypt and any other CA by directory URL ship with this package. A
 * CA with an API of its own (EAB credentials generated on demand, domains to
 * pre-validate) implements this in the application.
 */
interface AcmeProvider
{
    public function directoryUrl(): string;

    /**
     * @return ExternalAccountBinding|null null when the CA doesn't use EAB
     *
     * @throws AcmeProviderException when it does, but there are no credentials yet
     */
    public function externalAccountBinding(): ?ExternalAccountBinding;
}
