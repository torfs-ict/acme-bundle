<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Unit\Provisioner;

use PHPUnit\Framework\TestCase;
use TorfsIct\Acme\Provisioner\TargetState;

final class TargetStateTest extends TestCase
{
    public function testTracksChanges(): void
    {
        $state = new TargetState(['id' => '1']);

        $state->set('id', '1');
        self::assertFalse($state->hasChanged(), 'setting the same value is no change');

        $state->set('id', null);
        $state->set('other', 'x');
        self::assertTrue($state->hasChanged());
        self::assertNull($state->get('id'));
        self::assertSame(['other' => 'x'], $state->all());
    }
}
