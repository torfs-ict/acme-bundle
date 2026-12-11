<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * The ARI certificate identifier (RFC 9773 §4.1):
 * base64url(AuthorityKeyIdentifier keyIdentifier) "." base64url(serial DER content).
 */
final class CertId
{
    /**
     * @param string $authorityKeyId hex, with or without colons
     * @param string $serialHex      the serial number as hex (as openssl_x509_parse returns it)
     */
    public static function fromHex(string $authorityKeyId, string $serialHex): string
    {
        $aki = self::hexToBinary($authorityKeyId);
        $serial = self::hexToBinary($serialHex);
        $serial = ltrim($serial, "\0");
        // DER INTEGERs are signed: a serial whose top bit is set gets a leading zero byte.
        if ('' === $serial || \ord($serial[0]) >= 0x80) {
            $serial = "\0".$serial;
        }

        return Base64Url::encode($aki).'.'.Base64Url::encode($serial);
    }

    private static function hexToBinary(string $hex): string
    {
        $hex = strtolower(str_replace([':', ' '], '', $hex));
        if ('' === $hex || !ctype_xdigit($hex)) {
            throw new \InvalidArgumentException(\sprintf('"%s" is not a hex string.', $hex));
        }
        if (1 === \strlen($hex) % 2) {
            $hex = '0'.$hex;
        }

        return (string) hex2bin($hex);
    }
}
