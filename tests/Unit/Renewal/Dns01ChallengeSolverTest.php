<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Renewal;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Cloudflare\Cloudflare;
use TorfsIct\Acme\Dns\DohResolver;
use TorfsIct\Acme\Dns\PropagationWaiter;
use TorfsIct\Acme\Renewal\ChallengeProviderList;
use TorfsIct\Acme\Renewal\DefaultChallengeSolverFactory;
use TorfsIct\Acme\Renewal\Dns01ChallengeSolver;
use TorfsIct\Acme\Renewal\Store\ManagedCertificate;
use TorfsIct\Acme\Testing\FakeCloudflareApi;
use TorfsIct\Acme\Util\ApiException;

final class Dns01ChallengeSolverTest extends TestCase
{
    private FakeCloudflareApi $cloudflare;

    /** Whether public DNS serves what the zone holds, or nothing at all. */
    private bool $propagates = true;

    protected function setUp(): void
    {
        $this->cloudflare = new FakeCloudflareApi(['example.test']);
    }

    public function testPublishesThroughTheProviderThatCoversTheDomainAndWaitsForPublicDns(): void
    {
        $solver = $this->solver(new Cloudflare(new FakeCloudflareApi(['elsewhere.test'])), new Cloudflare($this->cloudflare));

        $solver->present('www.example.test', 'token-value');
        $solver->cleanup('www.example.test', 'token-value');

        self::assertSame(['create TXT _acme-challenge.www.example.test token-value', 'delete rec-1'], $this->cloudflare->calls);
        self::assertSame([], $this->cloudflare->records, 'the challenge records are removed again');
    }

    public function testPublishesAWildcardsChallengeAtItsBaseName(): void
    {
        $this->solver(new Cloudflare($this->cloudflare))->present('*.example.test', 'token-value');

        self::assertSame(['create TXT _acme-challenge.example.test token-value'], $this->cloudflare->calls);
    }

    public function testFailsWhenNoProviderCoversADomain(): void
    {
        $this->expectException(ApiException::class);
        $this->expectExceptionMessage('No challenge provider covers www.example.test: configure one (e.g. Cloudflare) whose DNS holds that domain.');
        $this->solver(new Cloudflare(new FakeCloudflareApi(['elsewhere.test'])))->present('www.example.test', 'token-value');
    }

    public function testFailsAndCleansUpWhenTheRecordDoesNotShowUpInPublicDns(): void
    {
        $this->propagates = false;

        try {
            $this->solver(new Cloudflare($this->cloudflare))->present('www.example.test', 'token-value');
            self::fail('Expected the propagation to fail.');
        } catch (\RuntimeException $e) {
            self::assertSame('The TXT record _acme-challenge.www.example.test did not show up in public DNS within 300s.', $e->getMessage());
        }
        self::assertSame([], $this->cloudflare->records, 'what was published is still removed');
    }

    public function testStillReportsThePropagationProblemWhenTheCleanupFails(): void
    {
        $this->propagates = false;
        $this->cloudflare->deleteFailure = new ApiException('Cloudflare is down', 503);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('The TXT record _acme-challenge.www.example.test did not show up in public DNS within 300s.');
        $this->solver(new Cloudflare($this->cloudflare))->present('www.example.test', 'token-value');
    }

    public function testIgnoresACleanupForSomethingItDidNotPublish(): void
    {
        $this->solver(new Cloudflare($this->cloudflare))->cleanup('www.example.test', 'never-published');

        self::assertSame([], $this->cloudflare->calls);
    }

    private function solver(Cloudflare ...$providers): Dns01ChallengeSolver
    {
        $solver = new DefaultChallengeSolverFactory(new ChallengeProviderList(...$providers), $this->propagation())
            ->forCertificate(self::createStub(ManagedCertificate::class));
        self::assertInstanceOf(Dns01ChallengeSolver::class, $solver);

        return $solver;
    }

    /**
     * Public DNS serves whatever TXT records the fake zone holds right now.
     */
    private function propagation(): PropagationWaiter
    {
        $dns = new MockHttpClient(function (string $method, string $url): MockResponse {
            parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);
            $answers = [];
            foreach ($this->propagates ? $this->cloudflare->records : [] as $record) {
                if ('TXT' === $record->type && $record->name === ($query['name'] ?? null)) {
                    $answers[] = ['type' => 16, 'data' => '"'.$record->value().'"'];
                }
            }

            return new MockResponse((string) json_encode(['Status' => 0, 'Answer' => $answers]));
        });

        return new PropagationWaiter(new DohResolver($dns), new MockClock());
    }
}
