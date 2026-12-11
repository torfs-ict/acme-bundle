<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Renewal;

enum Outcome: string
{
    case Ok = 'ok';
    case Due = 'due';
    case Renewed = 'renewed';
    case Reinstalled = 'reinstalled';
    case Pending = 'pending';
    case Failed = 'failed';
}
