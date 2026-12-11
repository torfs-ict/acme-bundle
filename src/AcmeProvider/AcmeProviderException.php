<?php

declare(strict_types=1);

namespace TorfsIct\Acme\AcmeProvider;

/**
 * The provider can't hand out what's asked, e.g. EAB credentials before the
 * account was prepared. The renewal engine reports it as the run's failure.
 */
final class AcmeProviderException extends \RuntimeException
{
}
