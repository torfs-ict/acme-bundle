<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * The CA gave up on the order (status "invalid"): it can't be resumed, the
 * next attempt needs a new order.
 */
final class OrderInvalid extends \RuntimeException
{
}
