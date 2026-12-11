<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Util;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Util\Data;

final class DataTest extends TestCase
{
    public function testReadsStrings(): void
    {
        self::assertSame('a', Data::string(['k' => 'a'], 'k', 'ctx'));
        self::assertSame('42', Data::string(['k' => 42], 'k', 'ctx'), 'ids may come back as numbers');
        self::assertSame('a', Data::optionalString(['k' => 'a'], 'k', 'ctx'));
        self::assertNull(Data::optionalString(['k' => null], 'k', 'ctx'));
        self::assertNull(Data::optionalString([], 'k', 'ctx'));
    }

    public function testReadsIntegers(): void
    {
        self::assertSame(7, Data::int(['k' => 7], 'k', 'ctx'));
        self::assertSame(7, Data::int(['k' => '7'], 'k', 'ctx'));
    }

    public function testReadsBooleans(): void
    {
        self::assertFalse(Data::bool(['k' => false], 'k', 'ctx', true));
        self::assertTrue(Data::bool([], 'k', 'ctx', true));
    }

    public function testReadsArraysAndLists(): void
    {
        self::assertSame(['a' => 1], Data::array(['k' => ['a' => 1]], 'k', 'ctx'));
        self::assertSame([], Data::optionalArray([], 'k', 'ctx'));
        self::assertSame([1], Data::optionalArray(['k' => [1]], 'k', 'ctx'));
        self::assertSame(['a', 'b'], Data::stringList(['k' => ['x' => 'a', 'y' => 'b']], 'k', 'ctx'));
        self::assertSame([], Data::stringList([], 'k', 'ctx'));
        self::assertSame([['a' => 1], []], Data::mapList(['k' => [['a' => 1], []]], 'k', 'ctx'));
    }

    public function testDecodesJson(): void
    {
        self::assertSame(['a' => [1, 2]], Data::decodeJson('{"a": [1, 2]}', 'ctx'));
        self::assertSame([], Data::decodeJson('[]', 'ctx'));
    }

    /**
     * @return iterable<string, array{\Closure(): mixed, string}>
     */
    public static function invalidValues(): iterable
    {
        yield 'missing string' => [static fn (): string => Data::string([], 'k', 'ctx'), 'ctx: "k" must be a non-empty string.'];
        yield 'empty string' => [static fn (): string => Data::string(['k' => ''], 'k', 'ctx'), 'ctx: "k" must be a non-empty string.'];
        yield 'non-string optional' => [static fn (): ?string => Data::optionalString(['k' => []], 'k', 'ctx'), 'ctx: "k" must be a non-empty string.'];
        yield 'non-numeric int' => [static fn (): int => Data::int(['k' => '7a'], 'k', 'ctx'), 'ctx: "k" must be an integer.'];
        yield 'float int' => [static fn (): int => Data::int(['k' => 1.5], 'k', 'ctx'), 'ctx: "k" must be an integer.'];
        yield 'string bool' => [static fn (): bool => Data::bool(['k' => 'yes'], 'k', 'ctx', false), 'ctx: "k" must be true or false.'];
        yield 'missing array' => [static fn (): array => Data::array([], 'k', 'ctx'), 'ctx: "k" must be a map or list.'];
        yield 'scalar optional array' => [static fn (): array => Data::optionalArray(['k' => 'a'], 'k', 'ctx'), 'ctx: "k" must be a map or list.'];
        yield 'list with a non-string' => [static fn (): array => Data::stringList(['k' => ['a', 1]], 'k', 'ctx'), 'ctx: every entry of "k" must be a non-empty string.'];
        yield 'list with an empty string' => [static fn (): array => Data::stringList(['k' => ['']], 'k', 'ctx'), 'ctx: every entry of "k" must be a non-empty string.'];
        yield 'map list with a scalar' => [static fn (): array => Data::mapList(['k' => [[], 'a']], 'k', 'ctx'), 'ctx: every entry of "k" must be a map.'];
        yield 'invalid json' => [static fn (): array => Data::decodeJson('{', 'ctx'), 'ctx: invalid JSON (Syntax error).'];
        yield 'scalar json' => [static fn (): array => Data::decodeJson('"a"', 'ctx'), 'ctx: expected a JSON object or array.'];
    }

    /**
     * @param \Closure(): mixed $read
     */
    #[DataProvider('invalidValues')]
    public function testRejectsInvalidValues(\Closure $read, string $message): void
    {
        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage($message);
        $read();
    }
}
