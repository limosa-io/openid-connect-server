<?php

namespace IdaasTests;

use Idaas\OpenID\Session;
use PHPUnit\Framework\TestCase;

class SessionTest extends TestCase
{
    public function testAuthTimeOfTheLogin(): void
    {
        $login = new \DateTimeImmutable('-2 hours');

        $this->assertSame($login, (new Session($login))->getAuthTime());
    }

    public function testAuthTimeDefaultsToNow(): void
    {
        $this->assertEqualsWithDelta(time(), (new Session())->getAuthTime()->getTimestamp(), 5);
    }
}
