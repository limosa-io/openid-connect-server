<?php

namespace Idaas\OpenID\Grant;

use Idaas\OpenID\Entities\ClaimEntityInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;

interface ClaimTransferPolicyInterface
{
    /** Veto an otherwise eligible UserInfo claim for the new token. */
    public function allows(ClaimEntityInterface $claim, AccessTokenEntityInterface $token): bool;
}
