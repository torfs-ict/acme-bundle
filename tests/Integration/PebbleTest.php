<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Integration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\AcmeClient;
use TorfsIct\Acme\Acme\AcmeException;
use TorfsIct\Acme\Acme\CertificateIssuer;
use TorfsIct\Acme\Acme\Dns01Solver;
use TorfsIct\Acme\Acme\PendingOrder;
use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Tls\Certificate;

/**
 * The ACME client against Pebble, Let's Encrypt's test CA, set up to require
 * External Account Binding. Start it first:
 *
 *   docker compose -f tests/Integration/pebble/compose.yaml up -d
 */
final class PebbleTest extends TestCase
{
    private const string DIRECTORY = 'https://localhost:14000/dir';
    private const string CHALLTESTSRV = 'http://localhost:8055';
    private const string EAB_KID = 'acme-bundle-test';
    private const string EAB_HMAC = 'zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W';

    private HttpClientInterface $http;

    protected function setUp(): void
    {
        $this->http = HttpClient::create(['verify_peer' => false, 'verify_host' => false, 'timeout' => 10]);
        try {
            $this->http->request('GET', self::DIRECTORY)->getContent();
        } catch (\Throwable $e) {
            self::markTestSkipped('Pebble is not running: '.$e->getMessage());
        }
    }

    public function testEabIsRequired(): void
    {
        $this->expectException(AcmeException::class);
        new AcmeClient($this->http, self::DIRECTORY, AccountKey::generate())->registerAccount('ops@example.test');
    }

    public function testIssuesWithDns01ThenReusesTheAuthorizationAndReadsAri(): void
    {
        $acme = new AcmeClient($this->http, self::DIRECTORY, AccountKey::generate());
        $acme->registerAccount('ops@example.test', self::EAB_KID, self::EAB_HMAC);
        $domains = [bin2hex(random_bytes(4)).'.acme-bundle.test', 'www.'.bin2hex(random_bytes(4)).'.acme-bundle.test'];
        $solver = $this->challtestsrvSolver();

        $pending = null;
        $first = new CertificateIssuer($acme, $solver, new NativeClock(), 60, 1)->issue($domains, KeyType::Rsa2048, null, static function (PendingOrder $order) use (&$pending): void {
            $pending = $order;
        });
        $certificate = Certificate::fromPem($first->chainPem);
        self::assertSame($domains, $certificate->domains);
        self::assertNotNull($pending);
        self::assertGreaterThanOrEqual(2, \count(Certificate::splitChain($first->chainPem)));

        // The second order finds the names already authorized - the path a
        // CA's pre-validated domains take - so it must succeed without any
        // DNS solver, and replace the first via ARI.
        $certId = $certificate->certId();
        self::assertNotNull($certId);
        self::assertNotNull($acme->renewalInfo($certId), 'Pebble knows the certificate it issued');

        $second = new CertificateIssuer($acme, null, new NativeClock(), 60, 1)->issue($domains, KeyType::Ec256, null, static function (): void {}, $certId);
        self::assertNotSame($certificate->serial, Certificate::fromPem($second->chainPem)->serial);
    }

    public function testRequestsAProfile(): void
    {
        $acme = new AcmeClient($this->http, self::DIRECTORY, AccountKey::generate());
        $acme->registerAccount('ops@example.test', self::EAB_KID, self::EAB_HMAC);

        $issued = new CertificateIssuer($acme, $this->challtestsrvSolver(), new NativeClock(), 60, 1)->issue([bin2hex(random_bytes(4)).'.acme-bundle.test'], KeyType::Ec256, null, static function (): void {}, null, 'shortlived');
        $certificate = Certificate::fromPem($issued->chainPem);

        self::assertLessThanOrEqual(6 * 86400 + 60, $certificate->lifetimeSeconds());
    }

    private function challtestsrvSolver(): Dns01Solver
    {
        return new readonly class($this->http, self::CHALLTESTSRV) implements Dns01Solver {
            public function __construct(
                private HttpClientInterface $http,
                private string $base,
            ) {
            }

            public function present(string $domain, string $value): void
            {
                $this->http->request('POST', $this->base.'/set-txt', ['json' => ['host' => '_acme-challenge.'.$domain.'.', 'value' => $value]])->getContent();
            }

            public function cleanup(string $domain, string $value): void
            {
                $this->http->request('POST', $this->base.'/clear-txt', ['json' => ['host' => '_acme-challenge.'.$domain.'.']])->getContent();
            }
        };
    }
}
