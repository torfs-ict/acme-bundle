# Changelog

All notable changes to this package are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [2.0.0]

Ports four features that the certificate manager this package was extracted from gained after the extraction.

### Breaking

- `Renewal\Store\AcmeAccount` has a new method, `getPreferredChain(): ?string`. Return `null` to keep the CA's default chain.
- `Renewer`'s constructor takes a `Dns\CaaCheck` as its new fourth argument, after the `ChallengeSolverFactory`. Pass `new CaaCheck(new DohResolver($http))`. The bundle wires it.

### Added

- Preferred chains: `Acme\PreferredChain`, and the new `$preferredChain` argument of `AcmeClient::downloadCertificate()` and `CertificateIssuer::issue()`. These follow the CA's `Link: rel="alternate"` chains when the default chain doesn't go up to the preferred root. The renewer adds a note when no chain does.
- A CAA check before each new order: `Dns\CaaCheck` and `AcmeClient::caaIdentities()`. The renewer refuses an order that CAA forbids. A dry run says "the order would fail". A failed lookup only adds a note.
- `Renewer::needsOrder()`: whether a certificate needs an order now, decided from the stored certificate and ARI without probing the targets.
- ARI's explanation URL in `Decision::$explanationUrl` and `CertificateReport::$explanationUrl`. `ReportFormatter` prints it as "The CA's explanation: …".
- `FakeAcmeServer::$alternateChains` and `FakeAcmeServer::$caaIdentities`, and `InMemoryAcmeAccount::$preferredChain`.

## [1.0.0]

The first release, extracted from an internal certificate manager.

### Added

- An RFC 8555 ACME client with External Account Binding, profiles, ARI
  (RFC 9773), `replaces`, and orders that resume across runs.
- Role interfaces for the CA (`AcmeProvider`), the DNS for dns-01
  (`ChallengeProvider`, `DnsRecordManager`) and where certificates go
  (`Provisioner`).
- Implementations of those roles:
  - Let's Encrypt and any ACME CA (`GenericAcme`)
  - Cloudflare
  - Laravel Forge, on its organization API and on its legacy per-site API
- DNS-over-HTTPS propagation checks, TLS probing, chain verification, and
  completing chains from their AIA issuers.
- The storage-agnostic renewal engine:
  - `Renewer`, `AcmeAccounts`, `Dns01ChallengeSolver`, `DuePolicy`, and the
    run reports with `ReportFormatter`
  - the interfaces it works through: the models, the stores and the locators
- `SecretCipher` and its defuse/php-encryption implementation.
- `TorfsIctAcmeBundle` for Symfony.
- Test fakes in `TorfsIct\Acme\Testing`:
  - `FakeAcmeServer`, `FakeForgeApi`, `FakeCloudflareApi`, `FakeProbe`,
    `ScriptedHttpClient` and `RecordingDns01Solver`
  - the test CAs
  - in-memory stores

[2.0.0]: https://github.com/torfs-ict/acme-bundle/releases/tag/2.0.0
[1.0.0]: https://github.com/torfs-ict/acme-bundle/releases/tag/1.0.0
