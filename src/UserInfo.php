<?php

namespace Idaas\OpenID;

use Idaas\OpenID\Repositories\AccessTokenRepositoryInterface;
use Idaas\OpenID\Repositories\ClaimRepositoryInterface;
use Idaas\OpenID\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

class UserInfo
{
    protected $userRepository;
    protected $tokenRepository;
    protected $resourceServer;
    protected $claimRepository;

    public function __construct(
        UserRepositoryInterface $userRepository,
        AccessTokenRepositoryInterface $tokenRepository,
        ResourceServer $resourceServer,
        ClaimRepositoryInterface $claimRepository
    ) {
        $this->userRepository = $userRepository;
        $this->tokenRepository = $tokenRepository;
        $this->resourceServer = $resourceServer;
        $this->claimRepository = $claimRepository;
    }

    public function respondToUserInfoRequest(
        ServerRequestInterface $request,
        ResponseInterface $response
    ) {

        $validated = $this->resourceServer->validateAuthenticatedRequest($request);

        $validated->getAttribute('oauth_access_token_id');
        $validated->getAttribute('oauth_user_id');

        $token = $this->tokenRepository->getAccessToken($validated->getAttribute('oauth_access_token_id'));
        $user = $this->userRepository->getUserByIdentifier($validated->getAttribute('oauth_user_id'));

        // the token is still valid, but e.g. the user was deleted meanwhile
        if ($token === null || $user === null) {
            throw OAuthServerException::accessDenied('The access token or its user does not exist anymore');
        }

        $claimsRequested = $token->getClaims();

        foreach ($token->getScopes() as $scope) {
            $claims = $this->userRepository->getClaims(
                $this->claimRepository,
                $scope
            );
            if (count($claims) > 0) {
                array_push($claimsRequested, ...$claims);
            }
        }
        $response->getBody()->write(\json_encode(
            $this->userRepository->getUserInfoAttributes(
                $user,
                $claimsRequested,
                $token->getScopes()
            )
        ));

        return $response->withHeader('Content-Type', 'application/json');
    }
}
