<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * Builds the flattened JWS objects ACME requests are sent as (RFC 8555 §6.2).
 */
final class Jws
{
    /**
     * @param array<string, mixed>|null $payload null for a POST-as-GET (empty payload)
     * @param string|null               $kid     the account URL; null to embed the JWK instead (newAccount)
     *
     * @return array{protected: string, payload: string, signature: string}
     */
    public static function sign(AccountKey $key, ?array $payload, string $url, string $nonce, ?string $kid): array
    {
        $header = ['alg' => $key->alg(), 'nonce' => $nonce, 'url' => $url];
        if (null === $kid) {
            $header['jwk'] = $key->jwk();
        } else {
            $header['kid'] = $kid;
        }

        $protected = Base64Url::encode(self::json($header));
        // RFC 8555 §7.5.1: a challenge response is the empty object "{}", never "[]".
        $encodedPayload = match ($payload) {
            null => '',
            [] => Base64Url::encode('{}'),
            default => Base64Url::encode(self::json($payload)),
        };

        return [
            'protected' => $protected,
            'payload' => $encodedPayload,
            'signature' => Base64Url::encode($key->sign($protected.'.'.$encodedPayload)),
        ];
    }

    /**
     * The externalAccountBinding member of a newAccount request (RFC 8555 §7.3.4):
     * the account's JWK, MAC'ed with the CA-issued HMAC key.
     *
     * @param string $hmacKey base64url-encoded, as CAs hand it out
     *
     * @return array{protected: string, payload: string, signature: string}
     */
    public static function externalAccountBinding(AccountKey $key, string $eabKid, string $hmacKey, string $newAccountUrl): array
    {
        $protected = Base64Url::encode(self::json(['alg' => 'HS256', 'kid' => $eabKid, 'url' => $newAccountUrl]));
        $payload = Base64Url::encode(self::json($key->jwk()));

        return [
            'protected' => $protected,
            'payload' => $payload,
            'signature' => Base64Url::encode(hash_hmac('sha256', $protected.'.'.$payload, Base64Url::decode($hmacKey), true)),
        ];
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function json(array $data): string
    {
        return json_encode($data, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
    }
}
