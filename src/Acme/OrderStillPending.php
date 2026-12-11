<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Acme;

/**
 * The CA is still working on the order (e.g. OV organisation validation).
 * Not a failure: the order stays pending and the next run picks it up.
 */
final class OrderStillPending extends \RuntimeException
{
    public function __construct(
        public readonly Order $order,
    ) {
        parent::__construct(\sprintf('The ACME order %s is still "%s"; it will be resumed on the next run.', $order->url, $order->status));
    }
}
