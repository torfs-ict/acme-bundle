<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tls;

use TorfsIct\Acme\Acme\CertId;

/**
 * The bits of an X.509 leaf certificate renewal decisions are made on.
 */
final readonly class Certificate
{
    /**
     * @param list<string> $domains subjectAltName DNS names
     */
    public function __construct(
        public string $pem,
        public string $serial,
        public \DateTimeImmutable $notBefore,
        public \DateTimeImmutable $notAfter,
        public string $subject,
        public string $issuer,
        public array $domains,
        public ?string $authorityKeyId,
    ) {
    }

    public static function fromPem(string $pem): self
    {
        $leaf = self::splitChain($pem)[0] ?? throw new \InvalidArgumentException('No certificate found in the PEM data.');
        $data = openssl_x509_parse($leaf);
        if (false === $data) {
            throw new \InvalidArgumentException('Could not parse the certificate.');
        }

        $extensions = \is_array($data['extensions'] ?? null) ? $data['extensions'] : [];
        $domains = [];
        $san = $extensions['subjectAltName'] ?? '';
        foreach (\is_string($san) ? explode(',', $san) : [] as $entry) {
            $entry = trim($entry);
            if (str_starts_with($entry, 'DNS:')) {
                $domains[] = substr($entry, 4);
            }
        }

        $aki = $extensions['authorityKeyIdentifier'] ?? null;
        if (\is_string($aki) && 1 === preg_match('/(?:keyid:)?((?:[0-9A-Fa-f]{2}:)*[0-9A-Fa-f]{2})/', $aki, $matches)) {
            $aki = $matches[1];
        } else {
            $aki = null;
        }

        return new self(
            $leaf,
            strtoupper(self::string($data, 'serialNumberHex')),
            self::timestamp($data, 'validFrom_time_t'),
            self::timestamp($data, 'validTo_time_t'),
            self::name($data, 'subject'),
            self::name($data, 'issuer'),
            $domains,
            $aki,
        );
    }

    /**
     * @return list<string> every certificate in a PEM bundle, in order
     */
    public static function splitChain(string $pem): array
    {
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $pem, $matches);

        return array_map(static fn (string $cert): string => $cert."\n", $matches[0]);
    }

    public function lifetimeSeconds(): int
    {
        return $this->notAfter->getTimestamp() - $this->notBefore->getTimestamp();
    }

    public function remainingSeconds(\DateTimeImmutable $now): int
    {
        return $this->notAfter->getTimestamp() - $now->getTimestamp();
    }

    public function remainingDays(\DateTimeImmutable $now): float
    {
        return $this->remainingSeconds($now) / 86400;
    }

    public function isExpired(\DateTimeImmutable $now): bool
    {
        return $now >= $this->notAfter;
    }

    /**
     * The ARI certID, or null when the certificate lacks an authority key identifier.
     */
    public function certId(): ?string
    {
        return null === $this->authorityKeyId ? null : CertId::fromHex($this->authorityKeyId, $this->serial);
    }

    public function covers(string $domain): bool
    {
        foreach ($this->domains as $name) {
            if (0 === strcasecmp($name, $domain)) {
                return true;
            }
            if (str_starts_with($name, '*.') && 0 === strcasecmp(substr($name, 1), strstr($domain, '.') ?: '')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function string(array $data, string $key): string
    {
        $value = $data[$key] ?? null;
        if (!\is_string($value)) {
            // openssl_x509_parse() always returns the serial for a certificate it could parse.
            throw new \InvalidArgumentException(\sprintf('The certificate has no %s.', $key)); // @codeCoverageIgnore
        }

        return $value;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function timestamp(array $data, string $key): \DateTimeImmutable
    {
        $value = $data[$key] ?? null;
        if (!\is_int($value)) {
            // openssl_x509_parse() always returns the validity for a certificate it could parse.
            throw new \InvalidArgumentException(\sprintf('The certificate has no %s.', $key)); // @codeCoverageIgnore
        }

        return new \DateTimeImmutable('@'.$value);
    }

    /**
     * "CN (O)" for a subject or issuer, falling back to whichever is present.
     *
     * @param array<array-key, mixed> $data
     */
    private static function name(array $data, string $key): string
    {
        $name = \is_array($data[$key] ?? null) ? $data[$key] : [];
        $first = static function (mixed $value): ?string {
            if (\is_array($value)) {
                $value = reset($value);
            }

            return \is_string($value) ? $value : null;
        };
        $cn = $first($name['CN'] ?? null);
        $o = $first($name['O'] ?? null);

        return match (true) {
            null !== $cn && null !== $o => \sprintf('%s (%s)', $cn, $o),
            default => $cn ?? $o ?? 'unknown',
        };
    }
}
