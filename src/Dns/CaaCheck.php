<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Dns;

use TorfsIct\Acme\Util\ApiException;

/**
 * Whether CAA records (RFC 8659) let a CA issue for some domains - checked
 * before ordering, so a stale record (say, from when the domain was with
 * another CA) fails with a clear reason instead of a `caa` problem after
 * validation. The CA checks again itself: this is only the early warning.
 */
final readonly class CaaCheck
{
    /** Property tags this check knows; a critical record with any other tag forbids issuance. */
    private const array KNOWN_TAGS = ['issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc', 'contactemail', 'contactphone'];

    public function __construct(
        private DohResolver $resolver,
    ) {
    }

    /**
     * @param list<string> $domains
     * @param list<string> $identities the CA's issuer domain names (e.g. letsencrypt.org); none means nothing to check
     *
     * @return string|null why the CA may not issue for one of the domains, or null when it may
     *
     * @throws ApiException when a lookup fails: inconclusive
     */
    public function problem(array $domains, array $identities): ?string
    {
        $identities = array_map(strtolower(...), $identities);
        if ([] === $identities) {
            return null;
        }

        foreach ($domains as $domain) {
            $wildcard = str_starts_with($domain, '*.');
            $name = strtolower(rtrim($wildcard ? substr($domain, 2) : $domain, '.'));
            [$owner, $records] = $this->relevantRecords($name);
            if ([] === $records) {
                continue;
            }

            $parsed = array_map(self::parse(...), $records);
            $critical = array_filter($parsed, static fn (?array $r): bool => null !== $r && ($r['flags'] & 128) > 0 && !\in_array($r['tag'], self::KNOWN_TAGS, true));
            $issue = array_filter($parsed, static fn (?array $r): bool => null !== $r && 'issue' === $r['tag']);
            $issueWild = array_filter($parsed, static fn (?array $r): bool => null !== $r && 'issuewild' === $r['tag']);
            $governing = $wildcard && [] !== $issueWild ? $issueWild : $issue;

            $allowed = [] === $critical && ([] === $governing || [] !== array_filter($governing, static fn (array $r): bool => \in_array(self::issuer($r['value']), $identities, true)));
            if (!$allowed) {
                return \sprintf(
                    'CAA records at %s don\'t let %s issue for %s: %s',
                    $owner,
                    implode(' or ', $identities),
                    $domain,
                    implode('; ', $records),
                );
            }
        }

        return null;
    }

    /**
     * The first non-empty CAA RRset climbing from the name towards the root
     * (RFC 8659 §3); DNS-over-HTTPS follows CNAMEs on the way.
     *
     * @return array{string, list<string>} [the name it was found at, its records]
     */
    private function relevantRecords(string $name): array
    {
        $labels = explode('.', $name);
        while ([] !== $labels) {
            $candidate = implode('.', $labels);
            $records = $this->resolver->query($candidate, 'CAA');
            if ([] !== $records) {
                return [$candidate, $records];
            }
            array_shift($labels);
        }

        return [$name, []];
    }

    /**
     * A record in presentation format (0 issue "letsencrypt.org") or RFC 3597's
     * generic one (\# 22 00 05 69 73 73 75 65 ...); null when it is neither.
     *
     * @return array{flags: int, tag: string, value: string}|null
     */
    private static function parse(string $record): ?array
    {
        if (1 === preg_match('/^\\\#\s+\d+\s+([0-9a-f\s]+)$/i', trim($record), $m)) {
            $bytes = hex2bin((string) preg_replace('/\s+/', '', $m[1]));
            if (false === $bytes || \strlen($bytes) < 2) {
                return null;
            }
            $tagLength = \ord($bytes[1]);

            return ['flags' => \ord($bytes[0]), 'tag' => strtolower(substr($bytes, 2, $tagLength)), 'value' => substr($bytes, 2 + $tagLength)];
        }

        if (1 === preg_match('/^(\d+)\s+(\S+)\s*(.*)$/s', trim($record), $m)) {
            $value = trim($m[3]);
            if (str_starts_with($value, '"') && str_ends_with($value, '"') && \strlen($value) >= 2) {
                $value = stripslashes(substr($value, 1, -1));
            }

            return ['flags' => (int) $m[1], 'tag' => strtolower($m[2]), 'value' => $value];
        }

        return null;
    }

    /**
     * The issuer domain name of an issue/issuewild value, without its
     * parameters ("letsencrypt.org; validationmethods=dns-01"); empty for ";",
     * which allows no CA at all.
     */
    private static function issuer(string $value): string
    {
        return strtolower(trim(explode(';', $value, 2)[0]));
    }
}
