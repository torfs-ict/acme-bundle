<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Integration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\ClockInterface;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use TorfsIct\Acme\AcmeProvider\ExternalAccountBinding;
use TorfsIct\Acme\GenericAcme\GenericAcme;
use TorfsIct\Acme\Renewal\Outcome;
use TorfsIct\Acme\Tests\Support\ChalltestsrvChallengeProvider;
use TorfsIct\Acme\Tests\Support\RenewalWorld;
use TorfsIct\Acme\Tests\Support\TempDir;
use TorfsIct\Acme\Tls\Certificate as TlsCertificate;
use TorfsIct\Acme\Tls\ChainVerifier;

/**
 * A whole renewal through the engine against Pebble: an account at a generic
 * ACME CA with EAB, dns-01 answered through a challenge provider backed by
 * challtestsrv, and the issued version stored and installed on the (fake)
 * Forge target. Start Pebble first:
 *
 *   docker compose -f tests/Integration/pebble/compose.yaml up -d
 */
final class RenewalAgainstPebbleTest extends TestCase
{
    use RenewalWorld;
    use TempDir;

    private const string DIRECTORY = 'https://localhost:14000/dir';
    private const string ROOT = 'https://localhost:15000/roots/0';
    private const string CHALLTESTSRV = 'http://localhost:8055';
    private const string EAB_KID = 'acme-bundle-test';
    private const string EAB_HMAC = 'zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W';

    private HttpClientInterface $pebble;
    private ChalltestsrvChallengeProvider $dns;
    private string $rootFile;

    protected function setUp(): void
    {
        // Pebble's TLS and its root are made up on every start.
        $this->pebble = HttpClient::create(['verify_peer' => false, 'verify_host' => false, 'timeout' => 10]);
        try {
            $root = $this->pebble->request('GET', self::ROOT)->getContent();
        } catch (\Throwable $e) {
            self::markTestSkipped('Pebble is not running: '.$e->getMessage());
        }
        $this->rootFile = $this->createTempDir().'/pebble-root.pem';
        file_put_contents($this->rootFile, $root);

        $this->setUpRenewalWorld();
        $this->account->provider = new GenericAcme(self::DIRECTORY, new ExternalAccountBinding(self::EAB_KID, self::EAB_HMAC));
        $this->challengeProviders = [$this->dns = new ChalltestsrvChallengeProvider($this->pebble, self::CHALLTESTSRV)];

        // Public DNS serves what challtestsrv was given, as it would once propagated.
        $this->publicDns = new MockHttpClient(function (string $method, string $url): MockResponse {
            parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
            $value = $this->dns->published[\is_string($query['name'] ?? null) ? $query['name'] : ''] ?? null;

            return new MockResponse((string) json_encode(['Status' => 0, 'Answer' => null === $value ? [] : [['type' => 16, 'data' => '"'.$value.'"']]]));
        });
    }

    protected function tearDown(): void
    {
        if (isset($this->rootFile)) {
            $this->removeTempDir();
        }
    }

    public function testRenewsAndStoresAndInstallsTheIssuedVersion(): void
    {
        $report = $this->renewer(new ChainVerifier($this->rootFile))->run($this->certificate, force: true);

        self::assertSame(Outcome::Renewed, $report->outcome, implode('; ', $report->errors));
        self::assertSame([], $this->dns->published, 'the challenge records are removed again');
        self::assertNotNull($this->account->getAccountUrl(), 'the account was registered with EAB');

        $current = $this->certificate->getCurrent();
        self::assertNotNull($current);
        self::assertSame($report->issuedSerial, $current->getSerial());
        self::assertNull($current->getChainProblem());
        self::assertSame([$current], $this->certificate->versions);
        $issued = TlsCertificate::fromPem($current->getChainPem());
        self::assertSame(['www.example.test', 'example.test'], $issued->domains);
        self::assertStringContainsString('Pebble', $issued->issuer);
        self::assertSame($current->getChainPem(), $this->forge->activeChain(self::FORGE_DOMAIN), 'installed on the Forge site');
    }

    protected function acmeHttp(): HttpClientInterface
    {
        return $this->pebble;
    }

    protected function renewalClock(): ClockInterface
    {
        // Pebble validates and issues in real time.
        return new NativeClock();
    }
}
