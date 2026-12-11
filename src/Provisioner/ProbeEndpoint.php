<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Provisioner;

/**
 * Where to check what a target serves: the TLS server name, and the address
 * to connect to (null: wherever DNS for the host points).
 */
final readonly class ProbeEndpoint
{
    public function __construct(
        public string $host,
        public ?string $address,
    ) {
    }
}
