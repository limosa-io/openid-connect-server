<?php

namespace Idaas\OpenID\Grant;

use DateInterval;
use Idaas\OpenID\Entities\ClaimEntityInterface;
use Idaas\OpenID\Repositories\AccessTokenRepositoryInterface;
use Idaas\OpenID\Repositories\ClaimRepositoryInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\RefreshTokenGrant as LeagueRefreshTokenGrant;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

class RefreshTokenGrant extends LeagueRefreshTokenGrant
{
    private array $previousScopes = [];
    private array $requestedScopes = [];
    private array $claims = [];

    public function __construct(
        RefreshTokenRepositoryInterface $refreshTokens,
        private ClaimRepositoryInterface $claimRepository,
        private ?ClaimTransferPolicyInterface $policy = null
    ) {
        parent::__construct($refreshTokens);
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        if (!$this->accessTokenRepository instanceof AccessTokenRepositoryInterface) {
            throw new LogicException('OpenID refresh requires ' . AccessTokenRepositoryInterface::class);
        }

        // League calls the hooks below on the same grant. Isolate their state even
        // when a long-lived server processes nested requests or an exception occurs.
        return (clone $this)->refresh($request, $responseType, $accessTokenTTL);
    }

    private function refresh($request, $responseType, $accessTokenTTL): ResponseTypeInterface
    {
        return parent::respondToAccessTokenRequest($request, $responseType, $accessTokenTTL);
    }

    protected function validateOldRefreshToken(ServerRequestInterface $request, $clientId): array
    {
        $payload = parent::validateOldRefreshToken($request, $clientId);

        // Revocation can delete the old record. Read it only after League has
        // authenticated the client and checked the encrypted refresh token.
        if (in_array('openid', $payload['scopes'], true)) {
            $old = $this->accessTokenRepository->getAccessToken($payload['access_token_id']);
            if ($old !== null) {
                $this->previousScopes = $old->getScopes();
                $this->claims = $old->getClaims();
            }
        }

        return $payload;
    }

    public function validateScopes($scopes, $redirectUri = null): array
    {
        $validated = parent::validateScopes($scopes, $redirectUri);
        $this->requestedScopes = array_map(fn ($scope) => $scope->getIdentifier(), $validated);
        return $validated;
    }

    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        // League 9 can finalize scopes after validating the requested subset.
        foreach ($scopes as $scope) {
            if (!in_array($scope->getIdentifier(), $this->requestedScopes, true)) {
                throw OAuthServerException::invalidScope($scope->getIdentifier());
            }
        }

        $token = parent::issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);
        $claims = $this->eligibleClaims($token);
        if ($claims) {
            $this->accessTokenRepository->storeClaims($token, $claims);
        }

        return $token;
    }

    private function eligibleClaims(AccessTokenEntityInterface $token): array
    {
        $retained = array_map(fn ($scope) => $scope->getIdentifier(), $token->getScopes());
        if (!$this->claims || !in_array('openid', $retained, true)) {
            return [];
        }

        // An explicit claim independent of any scope survives narrowing. A
        // scope-derived permission must still have at least one granting scope.
        $mapped = [];
        foreach ($this->previousScopes as $scope) {
            $allowed = in_array($scope->getIdentifier(), $retained, true);
            foreach ($this->claimRepository->getClaimsByScope($scope) as $claim) {
                $name = $claim->getIdentifier();
                $mapped[$name] = $allowed || ($mapped[$name] ?? false);
            }
        }

        $eligible = [];
        foreach ($this->claims as $claim) {
            if ($claim->getType() === ClaimEntityInterface::TYPE_USERINFO
                && ($mapped[$claim->getIdentifier()] ?? true)
                && (!$this->policy || $this->policy->allows($claim, $token))) {
                $eligible[] = $claim;
            }
        }

        return $eligible;
    }
}
