<?php

namespace IdaasTests;

use Idaas\OpenID\SessionInformation;
use PHPUnit\Framework\TestCase;

class SessionInformationTest extends TestCase
{
    public function testJsonRoundTripKeepsAllValues(): void
    {
        $information = SessionInformation::fromJSON(
            (new SessionInformation())->setAcr('acr')->setAmr(['pwd', 'otp'])->setAzp('azp')->toJSON()
        );

        $this->assertSame('acr', $information->getAcr());
        $this->assertSame(['pwd', 'otp'], $information->getAmr());
        $this->assertSame('azp', $information->getAzp());
    }
}
