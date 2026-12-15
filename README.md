# torfs-ict/acme-bundle

Automated TLS certificates for PHP and Symfony. The package contains:

- an RFC 8555 ACME client with External Account Binding, profiles and ACME Renewal Information (RFC 9773)
- dns-01 through Cloudflare, with DNS-over-HTTPS propagation checks
- installation on Laravel Forge sites, through Forge's organization API or its legacy per-site API
- chain verification and completion
- a renewal engine that works on your storage, through a few interfaces

It needs PHP 8.4 or later. Symfony 7.4 or 8 is required for the HTTP client and clock, and is optional as a framework.

```sh
composer require torfs-ict/acme-bundle
```

## Concepts

A **managed certificate** has a name, a list of domains, an ACME account and one or more **install targets**. Each run of the `Renewer` works on one certificate, in this order:

1. It probes what every target serves.
2. It decides whether a new certificate is due. The CA's ARI window decides when there is one; otherwise a share of the lifetime does, `33%` by default.
3. When a certificate is due, it orders one and answers dns-01. It then stores the new version and installs it on every target.
4. It checks that each target actually serves the new serial.

Targets that drifted are installed again even when nothing is due.

Before a new order, the renewer checks the domains' **CAA records** (RFC 8659) against the issuer names in the CA's directory (`meta.caaIdentities`). When the records don't let the CA issue, the run fails with the record and no order is placed. A dry run says "the order would fail". A lookup that fails only adds a note, because the CA checks CAA itself. CAs whose directory lists no identities aren't checked.

An account can name a **preferred chain**, through `AcmeAccount::getPreferredChain()`, such as `ISRG Root X1`. When the CA offers alternate chains (RFC 8555 §7.4.2), the renewer takes the first chain whose top certificate is that root or was issued by it. When no chain matches, it keeps the CA's default chain and adds a note to the report.

When the CA moves a certificate's renewal window (ARI) and says why, the report carries the `explanationURL` as `CertificateReport::$explanationUrl`, and `ReportFormatter` prints it. The reason is usually an incident that will revoke certificates.

`Renewer::needsOrder($certificate)` tells whether a certificate needs an order right now. It decides from the stored certificate and ARI alone and probes no targets, so it is cheap enough to call every hour. Use it, for example, to run 6-day certificates more often than the rest.

The engine plays three roles, each an interface with implementations in this package:

| Role | Interface | Implementations |
| --- | --- | --- |
| The CA | `AcmeProvider\AcmeProvider` | `LetsEncrypt\LetsEncrypt::production()` / `::staging()`, `GenericAcme\GenericAcme` (any ACME CA, optionally with EAB) |
| The DNS for dns-01 | `ChallengeProvider\ChallengeProvider` (and `DnsRecordManager`) | `Cloudflare\Cloudflare` |
| Where certificates go | `Provisioner\Provisioner` | `LaravelForge\LaravelForge` |

Each implementation is bound to its own configuration when it's constructed. There are no settings bags.

## Using the clients on their own

```php
use Symfony\Component\HttpClient\HttpClient;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Cloudflare\Cloudflare;
use TorfsIct\Acme\LaravelForge\ForgeApis;
use TorfsIct\Acme\LaravelForge\ForgeApiVersion;
use TorfsIct\Acme\LaravelForge\ForgeCredentials;
use TorfsIct\Acme\LetsEncrypt\LetsEncrypt;

$http = HttpClient::create();

$acme = new AcmeClient($http, LetsEncrypt::production()->directoryUrl(), AccountKey::generate());
$cloudflare = Cloudflare::withToken($http, $cloudflareToken);
$forge = new ForgeApis($http)->for(new ForgeCredentials($forgeToken, 'my-org'));
$legacyForge = new ForgeApis($http)->for(new ForgeCredentials($forgeToken), ForgeApiVersion::Legacy);
```

`LetsEncrypt`, `GenericAcme` and `Cloudflare` each have a `check()` method for a "test connection" button.

The Cloudflare token needs two permissions: Zone > Zone > Read and Zone > DNS > Edit.

## The renewal engine

The engine doesn't know about your database. It reads your data through models (getters only) and changes it through stores. Your entities can implement the model interfaces directly. The store interfaces and the other seams are:

| Interface | What you provide |
| --- | --- |
| `Renewal\Store\ManagedCertificate`, `CertificateVersion`, `InstallTarget`, `AcmeAccount` | Read access to your entities |
| `Renewal\Store\CertificateStore` | Saving versions, the current version, pending orders, rate-limit holds, completed chains and installed serials |
| `Renewal\Store\AcmeAccountStore` | Saving an account's key and registration |
| `Renewal\AcmeProviderLocator` | The `AcmeProvider` for an account |
| `Renewal\ChallengeProviderLocator` | The `ChallengeProvider` for a certificate and domain. `ChallengeProviderList` picks the first that supports the domain |
| `Renewal\TargetProvisioning` | The `Provisioner` for a target, its state, and a label for when it can't describe itself |

**Every store method must save before it returns.** The `Renewer` calls them at the points where a crash would otherwise lose something: the pending order before the CA processes it, and the new version before it's installed. A run that dies halfway therefore resumes next time; it never orders, and pays, twice.

**A store changes the models it's given.** The renewer reads the changes back from the same objects.

Private keys and provider state are encrypted with a `Security\SecretCipher`. `DefuseSecretCipher` uses [defuse/php-encryption](https://github.com/defuse/php-encryption); generate a key with `vendor/bin/generate-defuse-key`.

### With Doctrine

A sketch. The getters already match what Doctrine entities usually have:

```php
#[ORM\Entity]
class Certificate implements ManagedCertificate
{
    // getName(), getDomains(), getKeyType(), getRenewBefore(), getAccount(),
    // getCurrent(), getPendingOrderUrl(), getPendingOrderKey(),
    // getPendingSince(), getOrderNotBefore(), getTargets()
}

final readonly class DoctrineCertificateStore implements CertificateStore
{
    public function __construct(private EntityManagerInterface $em) {}

    public function savePendingOrder(ManagedCertificate $certificate, string $orderUrl, string $encryptedKey, \DateTimeImmutable $since): void
    {
        \assert($certificate instanceof Certificate);
        $certificate->setPendingOrder($orderUrl, $encryptedKey, $since);
        $this->em->flush();
    }

    public function addVersion(ManagedCertificate $certificate, NewVersion $version): CertificateVersion
    {
        \assert($certificate instanceof Certificate);
        $stored = new IssuedCertificate($certificate, $version->serial, $version->notBefore, $version->notAfter,
            $version->chainPem, $version->encryptedKey, $version->issuedAt, $version->chainProblem);
        $this->em->persist($stored);
        $this->em->flush();

        return $stored;
    }

    // versionBySerial, makeCurrent, clearPendingOrder, holdOrdersUntil,
    // completeChain, recordInstalled: the same pattern.
}
```

`Testing\InMemory\InMemoryCertificateStore` is a complete reference implementation.

### Running it

```php
$renewer = new Renewer($store, new AcmeAccounts($http, $providers, $accountStore, $cipher),
    new DefaultChallengeSolverFactory($challengeProviders, new PropagationWaiter(new DohResolver($http), $clock)),
    new CaaCheck(new DohResolver($http)), $targets, new TlsProbe(), new ChainCompleter($http, new ChainVerifier()), $cipher, $clock);

$renewer->setLogger(fn (string $line) => $output->writeln($line));
$report = $renewer->run($certificate);          // or run($certificate, force: true), or status($certificate)
$renewer->reinstall($certificate, $olderVersion);

$report->outcome;                               // Ok, Due, Pending, Renewed, Reinstalled or Failed
$report->problems($now, criticalDays: 14);      // what a person should look at
ReportFormatter::subject($reports, $now, 14, prefix: '[certs]');
```

## Symfony

Register `TorfsIct\Acme\TorfsIctAcmeBundle` and configure it:

```yaml
# config/packages/torfs_ict_acme.yaml
torfs_ict_acme:
    encryption_key: '%env(APP_ENCRYPTION_KEY)%'   # required
    http_client: http_client                        # service ids, these are the defaults
    clock: clock
    ca_file: null                                   # roots chains must lead to; default: composer/ca-bundle
    renewal:
        enabled: false
```

The bundle always wires these services:

- `DohResolver`, `PropagationWaiter` and `CaaCheck`
- `TlsProbe`, as `CertificateProbe`
- `ChainVerifier` and `ChainCompleter`
- `DefuseSecretCipher`, as `SecretCipher`
- `ForgeApis`

With `renewal.enabled` it also wires `AcmeAccounts`, `DefaultChallengeSolverFactory` and the `Renewer`. In that case, register your implementations of these interfaces as services or aliases, under the interface names:

- `CertificateStore`
- `AcmeAccountStore`
- `AcmeProviderLocator`
- `ChallengeProviderLocator`
- `TargetProvisioning`

## Laravel Forge

```php
$forge = new LaravelForge(
    new ForgeApis($http, $clock)->for($credentials, ForgeApiVersion::Organization),
    new ForgeTarget(server: 123, site: 456),
    $clock,
);
// or: new ForgeApis($http, $clock)->provisioner($credentials, $target)
```

`ForgeTarget` takes these arguments:

- the server and the site
- optionally the domain the certificate goes on (default: the certificate's first domain)
- optionally the address to check (default: the server's IP)
- the API version

Both APIs follow the same steps:

1. Upload the chain and key.
2. Wait until Forge has installed it.
3. Activate it.
4. Remove the certificate it replaces.

`LaravelForge` keeps the id of what it installed in the target's state, under `forge_certificate_id`.

### Organization API (`/api/orgs/{organization}`)

Certificates belong to a domain record of the site. The token needs the `server:view`, `site:meta` and `site:manage-ssl` scopes.

### Legacy API (`/api/v1`)

Certificates belong to the site itself. Forge marks this API deprecated but still serves it, and hasn't announced an end date. It needs no organization: use `new ForgeCredentials($token)`.

Its documentation lists no token scopes. It also only shows an install's progress as `request_status` (`creating`, `created`). The client counts `created` as installed, and uses a `status` field when Forge sends one.

Whatever a status says, the renewer only reports success once the target actually serves the new serial.

## Testing your application

`TorfsIct\Acme\Testing` ships fakes that work with the real clients:

| Fake | What it stands in for |
| --- | --- |
| `FakeAcmeServer` | An ACME CA behind `MockHttpClient`: EAB, orders, ARI, profiles, rate limits, reissued serials, slow orders, alternate chains, CAA identities |
| `FakeForgeApi` | Forge's organization and legacy APIs from one in-memory model. `activeChain()` / `activeSiteChain()` show what nginx would serve |
| `FakeCloudflareApi` | Cloudflare's DNS |
| `FakeProbe` | Probing a target: serves whatever a closure returns |
| `ScriptedHttpClient` | An HTTP client that answers from a script |
| `RecordingDns01Solver` | A dns-01 solver that records what it was asked to do |
| `TestCa`, `TestCaHierarchy` | A throwaway root, or a root with an intermediate, to issue test chains |
| `InMemory\*` | The models, the stores (with a `$journal` of every call), the locators and the target provisioning |

The package's own `tests/Functional/Renewal/RenewerTest.php` shows them working together.

## Development

```sh
composer ci                 # php-cs-fixer, PHPStan (level max), PHPUnit with a 100% line-coverage gate (needs pcov)
composer test               # unit and functional suites, no coverage
```

The Pebble integration tests are described in [tests/Integration](tests/Integration/README.md).

## License

MIT, see [LICENSE](LICENSE).
