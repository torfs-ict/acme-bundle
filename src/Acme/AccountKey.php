<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

use TorfsIct\Acme\Crypto\KeyType;
use TorfsIct\Acme\Crypto\OpenSsl;

/**
 * The key an ACME account is bound to: signs every request (JWS) and is
 * identified by its JWK. ES256 by default; RS256 for an imported RSA key.
 */
final readonly class AccountKey
{
    private function __construct(
        private \OpenSSLAsymmetricKey $key,
        public string $pem,
    ) {
    }

    public static function generate(): self
    {
        $key = OpenSsl::generateKey(KeyType::Ec256);

        return new self($key, OpenSsl::exportKey($key));
    }

    public static function fromPem(string $pem): self
    {
        return new self(OpenSsl::loadKey($pem), $pem);
    }

    public function alg(): string
    {
        return match ($this->details()['type']) {
            \OPENSSL_KEYTYPE_RSA => 'RS256',
            \OPENSSL_KEYTYPE_EC => match ($this->curveBytes()) {
                32 => 'ES256',
                48 => 'ES384',
                default => throw new \LogicException('Unsupported EC curve for an ACME account key.'),
            },
            default => throw new \LogicException('Unsupported key type for an ACME account key.'),
        };
    }

    /**
     * @return array<string, string> members in the lexicographic order RFC 7638 thumbprints need
     */
    public function jwk(): array
    {
        $details = $this->details();

        if (\OPENSSL_KEYTYPE_RSA === $details['type']) {
            $rsa = $details['rsa'];

            return ['e' => Base64Url::encode($rsa['e']), 'kty' => 'RSA', 'n' => Base64Url::encode($rsa['n'])];
        }

        $size = $this->curveBytes();
        $ec = $details['ec'];

        return [
            'crv' => 32 === $size ? 'P-256' : 'P-384',
            'kty' => 'EC',
            'x' => Base64Url::encode(str_pad($ec['x'], $size, "\0", \STR_PAD_LEFT)),
            'y' => Base64Url::encode(str_pad($ec['y'], $size, "\0", \STR_PAD_LEFT)),
        ];
    }

    /**
     * The RFC 7638 JWK thumbprint, used in key authorizations.
     */
    public function thumbprint(): string
    {
        return Base64Url::encode(hash('sha256', json_encode($this->jwk(), \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES), true));
    }

    /**
     * A JWS signature over $data: raw r||s for ECDSA (RFC 7518 §3.4), not DER.
     */
    public function sign(string $data): string
    {
        $isEc = \OPENSSL_KEYTYPE_EC === $this->details()['type'];
        $algorithm = $isEc && 48 === $this->curveBytes() ? \OPENSSL_ALGO_SHA384 : \OPENSSL_ALGO_SHA256;

        if (!openssl_sign($data, $signature, $this->key, $algorithm) || !\is_string($signature)) {
            throw new \RuntimeException('Could not sign the ACME request: '.OpenSsl::lastError());
        }

        return $isEc ? self::derToRawSignature($signature, $this->curveBytes()) : $signature;
    }

    /**
     * @return array{type: int, rsa: array{n: string, e: string}, ec: array{x: string, y: string, curve_name: string}}
     */
    private function details(): array
    {
        $details = openssl_pkey_get_details($this->key);
        if (false === $details) {
            // OpenSSL can always describe a key it loaded; this is a safety net.
            throw new \RuntimeException('Could not read the account key: '.OpenSsl::lastError()); // @codeCoverageIgnore
        }

        $rsa = \is_array($details['rsa'] ?? null) ? $details['rsa'] : [];
        $ec = \is_array($details['ec'] ?? null) ? $details['ec'] : [];
        $string = static fn (array $part, string $key): string => \is_string($part[$key] ?? null) ? $part[$key] : '';

        return [
            'type' => \is_int($details['type'] ?? null) ? $details['type'] : -1,
            'rsa' => ['n' => $string($rsa, 'n'), 'e' => $string($rsa, 'e')],
            'ec' => ['x' => $string($ec, 'x'), 'y' => $string($ec, 'y'), 'curve_name' => $string($ec, 'curve_name')],
        ];
    }

    private function curveBytes(): int
    {
        return match ($this->details()['ec']['curve_name']) {
            'prime256v1' => 32,
            'secp384r1' => 48,
            default => 0,
        };
    }

    private static function derToRawSignature(string $der, int $size): string
    {
        // ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
        $offset = 0;
        self::readTag($der, $offset, 0x30);
        $r = self::readTag($der, $offset, 0x02);
        $s = self::readTag($der, $offset, 0x02);

        return str_pad(ltrim($r, "\0"), $size, "\0", \STR_PAD_LEFT).str_pad(ltrim($s, "\0"), $size, "\0", \STR_PAD_LEFT);
    }

    private static function readTag(string $der, int &$offset, int $tag): string
    {
        if (!isset($der[$offset + 1]) || \ord($der[$offset]) !== $tag) {
            throw new \RuntimeException('Malformed ECDSA signature.');
        }
        $length = \ord($der[$offset + 1]);
        $offset += 2;
        if ($length & 0x80) {
            $bytes = $length & 0x7F;
            $length = 0;
            for ($i = 0; $i < $bytes; ++$i) {
                $length = ($length << 8) | \ord($der[$offset++] ?? "\0");
            }
        }
        if (0x30 === $tag) {
            return '';
        }
        $value = substr($der, $offset, $length);
        $offset += $length;

        return $value;
    }
}
