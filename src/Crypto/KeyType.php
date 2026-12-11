<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Crypto;

enum KeyType: string
{
    case Rsa2048 = 'rsa-2048';
    case Rsa3072 = 'rsa-3072';
    case Rsa4096 = 'rsa-4096';
    case Ec256 = 'ec-256';
    case Ec384 = 'ec-384';
}
