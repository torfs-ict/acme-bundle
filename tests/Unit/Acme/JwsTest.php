<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Acme;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Acme\AccountKey;
use TorfsIct\Acme\Acme\Base64Url;
use TorfsIct\Acme\Acme\Jws;
use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;

final class JwsTest extends TestCase
{
    public function testEs256SignatureVerifiesAgainstThePublicKey(): void
    {
        $key = AccountKey::generate();
        $jws = Jws::sign($key, ['hello' => 'world'], 'https://acme.test/new-order', 'nonce-1', 'https://acme.test/account/1');

        $header = self::decode($jws['protected']);
        self::assertSame(['alg' => 'ES256', 'nonce' => 'nonce-1', 'url' => 'https://acme.test/new-order', 'kid' => 'https://acme.test/account/1'], $header);
        self::assertSame(['hello' => 'world'], self::decode($jws['payload']));

        $raw = Base64Url::decode($jws['signature']);
        self::assertSame(64, \strlen($raw), 'ES256 signatures are raw r||s, 64 bytes');
        $der = self::rawToDer($raw);
        self::assertSame(1, openssl_verify($jws['protected'].'.'.$jws['payload'], $der, self::publicKey($key), \OPENSSL_ALGO_SHA256));
    }

    public function testRs256KeysEmbedTheJwkForNewAccount(): void
    {
        $key = AccountKey::fromPem(OpenSsl::exportKey(OpenSsl::generateKey(KeyType::Rsa2048)));
        $jws = Jws::sign($key, null, 'https://acme.test/new-account', 'n', null);

        $header = self::decode($jws['protected']);
        self::assertSame('RS256', $header['alg']);
        self::assertSame($key->jwk(), $header['jwk']);
        self::assertSame('', $jws['payload'], 'POST-as-GET has an empty payload');
        self::assertSame(1, openssl_verify($jws['protected'].'.', Base64Url::decode($jws['signature']), self::publicKey($key), \OPENSSL_ALGO_SHA256));
    }

    public function testAnEmptyPayloadIsAnEmptyJsonObject(): void
    {
        $jws = Jws::sign(AccountKey::generate(), [], 'https://acme.test/chall/1', 'n', 'https://acme.test/account/1');

        self::assertSame('{}', Base64Url::decode($jws['payload']));
    }

    public function testExternalAccountBindingIsAnHmacOverTheAccountJwk(): void
    {
        $key = AccountKey::generate();
        $hmacKey = Base64Url::encode('secret-hmac-key');
        $eab = Jws::externalAccountBinding($key, 'kid-1', $hmacKey, 'https://acme.test/new-account');

        self::assertSame(['alg' => 'HS256', 'kid' => 'kid-1', 'url' => 'https://acme.test/new-account'], self::decode($eab['protected']));
        self::assertSame($key->jwk(), self::decode($eab['payload']));
        self::assertSame(
            Base64Url::encode(hash_hmac('sha256', $eab['protected'].'.'.$eab['payload'], 'secret-hmac-key', true)),
            $eab['signature'],
        );
    }

    public function testThumbprintIsTheSha256OfTheCanonicalJwk(): void
    {
        $key = AccountKey::generate();
        $jwk = $key->jwk();
        self::assertSame(['crv', 'kty', 'x', 'y'], array_keys($jwk));
        self::assertSame(Base64Url::encode(hash('sha256', (string) json_encode($jwk), true)), $key->thumbprint());
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function decode(string $part): array
    {
        $data = json_decode(Base64Url::decode($part), true);
        self::assertIsArray($data);

        return $data;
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
        $body = $int(substr($raw, 0, 32)).$int(substr($raw, 32));

        return "\x30".\chr(\strlen($body)).$body;
    }
}
