<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\Base64Url;

final class Base64UrlTest extends TestCase
{
    public function testEncodesUrlSafeWithoutPadding(): void
    {
        self::assertSame('-_8', Base64Url::encode("\xfb\xff"));
        self::assertSame('YQ', Base64Url::encode('a'));
        self::assertSame('', Base64Url::encode(''));
    }

    public function testDecodesWhatItEncodes(): void
    {
        self::assertSame("\xfb\xff", Base64Url::decode('-_8'));
        self::assertSame('a', Base64Url::decode('YQ'));
    }

    public function testRejectsInvalidData(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Base64Url::decode('not*base64');
    }
}
