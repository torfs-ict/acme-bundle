<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\Base64Url;
use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;

final class AccountKeyTest extends TestCase
{
    public function testEs384KeysSignWithSha384(): void
    {
        $key = AccountKey::fromPem(OpenSsl::exportKey(OpenSsl::generateKey(KeyType::Ec384)));

        self::assertSame('ES384', $key->alg());
        $jwk = $key->jwk();
        self::assertSame('P-384', $jwk['crv']);
        self::assertSame(48, \strlen(Base64Url::decode($jwk['x'])));

        $signature = $key->sign('payload');
        self::assertSame(96, \strlen($signature), 'ES384 signatures are raw r||s, 96 bytes');
        self::assertSame(1, openssl_verify('payload', self::rawToDer($signature), self::publicKey($key), \OPENSSL_ALGO_SHA384));
    }

    public function testRejectsAnEcCurveAcmeDoesNotUse(): void
    {
        $key = AccountKey::fromPem(self::pem(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp521r1']));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Unsupported EC curve');
        $key->alg();
    }

    public function testRejectsAKeyTypeAcmeDoesNotUse(): void
    {
        $key = AccountKey::fromPem(self::pem(['private_key_type' => \OPENSSL_KEYTYPE_X25519]));

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Unsupported key type');
        $key->alg();
    }

    public function testReportsAKeyThatCannotSign(): void
    {
        $key = AccountKey::fromPem(self::pem(['private_key_type' => \OPENSSL_KEYTYPE_X25519]));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Could not sign the ACME request');
        $key->sign('payload');
    }

    public function testConvertsDerSignaturesWithLongFormLengths(): void
    {
        $r = "\x00\x80".str_repeat("\x11", 65);
        $s = str_repeat("\x22", 66);
        $body = "\x02".\chr(\strlen($r)).$r."\x02".\chr(\strlen($s)).$s;
        $der = "\x30\x81".\chr(\strlen($body)).$body;

        $raw = new \ReflectionMethod(AccountKey::class, 'derToRawSignature')->invoke(null, $der, 66);

        self::assertSame("\x80".str_repeat("\x11", 65).$s, $raw);
    }

    public function testRejectsAMalformedDerSignature(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Malformed ECDSA signature.');
        new \ReflectionMethod(AccountKey::class, 'derToRawSignature')->invoke(null, "\x31\x00", 32);
    }

    /**
     * @param array<string, int|string> $options
     */
    private static function pem(array $options): string
    {
        $key = openssl_pkey_new($options);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $key);

        return OpenSsl::exportKey($key);
    }

    private static function publicKey(AccountKey $key): \OpenSSLAsymmetricKey
    {
        $details = openssl_pkey_get_details(OpenSsl::loadKey($key->pem));
        self::assertIsArray($details);
        self::assertIsString($details['key']);
        $public = openssl_pkey_get_public($details['key']);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $public);

        return $public;
    }

    private static function rawToDer(string $raw): string
    {
        $int = static function (string $bytes): string {
            $bytes = ltrim($bytes, "\0");
            if (\ord($bytes[0]) >= 0x80) {
                $bytes = "\0".$bytes;
            }

            return "\x02".\chr(\strlen($bytes)).$bytes;
        };
        $half = intdiv(\strlen($raw), 2);
        $body = $int(substr($raw, 0, $half)).$int(substr($raw, $half));

        return "\x30".\chr(\strlen($body)).$body;
    }
}
