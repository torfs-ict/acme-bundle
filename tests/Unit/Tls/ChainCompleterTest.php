<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Tls;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use TorfsIct\Acme\Testing\TestCa;
use TorfsIct\Acme\Testing\TestCaHierarchy;
use TorfsIct\Acme\Tls\Certificate;
use TorfsIct\Acme\Tls\ChainCompleter;
use TorfsIct\Acme\Tls\ChainVerifier;

final class ChainCompleterTest extends TestCase
{
    public function testLeavesAChainThatVerifiesAlone(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $chain = $hierarchy->issue(['www.example.test'])[0].$hierarchy->intermediatePem;
        $http = new MockHttpClient();

        $completed = new ChainCompleter($http, $hierarchy->chainVerifier())->complete($chain);

        self::assertSame($chain, $completed->pem);
        self::assertNull($completed->problem);
        self::assertFalse($completed->wasCompleted());
        self::assertSame(0, $http->getRequestsCount());
    }

    public function testFetchesTheMissingIntermediateFromTheLeafsAiaUrl(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $leaf = $hierarchy->issue(['www.example.test'])[0];
        $http = new MockHttpClient(static fn (string $method, string $url): MockResponse => new MockResponse(TestCaHierarchy::INTERMEDIATE_URL === $url ? $hierarchy->intermediateDer() : '', ['http_code' => TestCaHierarchy::INTERMEDIATE_URL === $url ? 200 : 404]));

        $completed = new ChainCompleter($http, $hierarchy->chainVerifier())->complete($leaf);

        self::assertNull($completed->problem);
        self::assertTrue($completed->wasCompleted());
        self::assertSame([TestCaHierarchy::INTERMEDIATE_URL], $completed->fetchedFrom);
        self::assertSame([$leaf, $hierarchy->intermediatePem], Certificate::splitChain($completed->pem), 'leaf first, then its issuer');
    }

    public function testPutsTheIntermediateBeforeWhatTheCaSent(): void
    {
        // As some CAs send it: leaf and a cross-signed root, no intermediate.
        $hierarchy = TestCaHierarchy::get();
        $leaf = $hierarchy->issue(['www.example.test'])[0];
        $other = TestCa::get()->pem;

        $completed = new ChainCompleter(new MockHttpClient(new MockResponse($hierarchy->intermediatePem)), $hierarchy->chainVerifier())->complete($leaf.$other);

        self::assertNull($completed->problem, 'a PEM answer works too');
        self::assertSame([$leaf, $hierarchy->intermediatePem, $other], Certificate::splitChain($completed->pem));
    }

    public function testKeepsTheChainWhenTheIssuerCannotBeHad(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $leaf = $hierarchy->issue(['www.example.test'])[0];

        foreach ([new MockResponse('', ['http_code' => 404]), new MockResponse('', ['error' => 'Could not resolve host']), new MockResponse('not a certificate')] as $answer) {
            $completed = new ChainCompleter(new MockHttpClient($answer), $hierarchy->chainVerifier())->complete($leaf);

            self::assertSame($leaf, $completed->pem);
            self::assertStringContainsString('doesn\'t lead to a trusted root', (string) $completed->problem);
            self::assertFalse($completed->wasCompleted());
        }
    }

    public function testOnlyKeepsWhatItAddedWhenTheResultVerifies(): void
    {
        // The intermediate is found, but the public roots don't trust the test root.
        $hierarchy = TestCaHierarchy::get();
        $leaf = $hierarchy->issue(['www.example.test'])[0];

        $completed = new ChainCompleter(new MockHttpClient(new MockResponse($hierarchy->intermediateDer())), new ChainVerifier())->complete($leaf);

        self::assertSame($leaf, $completed->pem);
        self::assertNotNull($completed->problem);
        self::assertFalse($completed->wasCompleted());
    }

    public function testDoesNotFetchWhatItAlreadyHas(): void
    {
        $hierarchy = TestCaHierarchy::get();
        $chain = $hierarchy->issue(['www.example.test'])[0].$hierarchy->intermediatePem;

        $completed = new ChainCompleter(new MockHttpClient(new MockResponse($hierarchy->intermediateDer())), new ChainVerifier())->complete($chain);

        self::assertSame($chain, $completed->pem);
        self::assertNotNull($completed->problem);
    }

    public function testCannotCompleteALeafWithoutAiaUrl(): void
    {
        $leaf = TestCa::get()->issue(['www.example.test'])[0];
        $http = new MockHttpClient();

        $completed = new ChainCompleter($http, new ChainVerifier())->complete($leaf);

        self::assertNotNull($completed->problem);
        self::assertSame(0, $http->getRequestsCount());
    }
}
