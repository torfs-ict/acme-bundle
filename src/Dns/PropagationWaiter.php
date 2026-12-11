<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Dns;

use Symfony\Component\Clock\ClockInterface;
use TorfsIct\Acme\Util\ApiException;

/**
 * Waits until public DNS (DNS-over-HTTPS) serves a record: a dns-01 TXT
 * value before the CA is asked to check it, or a set-up CNAME.
 */
final readonly class PropagationWaiter
{
    public function __construct(
        private DohResolver $resolver,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return string|null null once the record is served; otherwise why it
     *                     isn't after $timeoutSeconds
     */
    public function waitFor(string $name, string $type, string $value, int $timeoutSeconds, int $intervalSeconds = 5): ?string
    {
        $expected = self::normalize($type, $value);
        $waited = 0;
        while (true) {
            // A failed lookup counts as "not yet": the resolver may be briefly unavailable.
            try {
                $served = array_map(static fn (string $v): string => self::normalize($type, $v), $this->resolver->query($name, $type));
                if (\in_array($expected, $served, true)) {
                    return null;
                }
                $failure = null;
            } catch (ApiException $e) {
                $failure = $e->getMessage();
            }
            if ($waited >= $timeoutSeconds) {
                return \sprintf('The %s record %s did not show up in public DNS within %ds%s.', $type, $name, $timeoutSeconds, null === $failure ? '' : ' (last lookup failed: '.$failure.')');
            }
            $this->clock->sleep($intervalSeconds);
            $waited += $intervalSeconds;
        }
    }

    private static function normalize(string $type, string $value): string
    {
        // Host names compare case-insensitively, with or without the root dot.
        return 'TXT' === $type ? $value : strtolower(rtrim($value, '.'));
    }
}
