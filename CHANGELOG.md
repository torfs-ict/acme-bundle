# Changelog

All notable changes to this package are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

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

[1.0.0]: https://github.com/torfs-ict/acme-bundle/releases/tag/1.0.0
