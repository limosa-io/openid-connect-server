<?php

namespace IdaasTests;

use Idaas\OpenID\Entities\AccessTokenEntityInterface;
use Idaas\OpenID\Repositories\AccessTokenRepositoryInterface;
use Idaas\OpenID\Repositories\ClaimRepositoryInterface;
use Idaas\OpenID\Repositories\UserRepositoryInterface;
use Idaas\OpenID\UserInfo;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\UserEntity;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

class UserInfoTest extends TestCase
{
    private function createToken(): AccessTokenEntityInterface
    {
        $token = $this->createMock(AccessTokenEntityInterface::class);
        $token->method('getClaims')->willReturn([]);
        $token->method('getScopes')->willReturn([]);

        return $token;
    }

    private function respond(
        ResponseInterface $response,
        ?UserEntityInterface $user,
        ?AccessTokenEntityInterface $token
    ): ResponseInterface {
        $request = (new ServerRequest('GET', '/userinfo'))
            ->withAttribute('oauth_access_token_id', 'token')
            ->withAttribute('oauth_user_id', 'user');
        $resourceServer = $this->createMock(ResourceServer::class);
        $resourceServer->method('validateAuthenticatedRequest')->willReturn($request);
        $tokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $tokens->method('getAccessToken')->willReturn($token);
        $users = $this->createMock(UserRepositoryInterface::class);
        $users->method('getUserByIdentifier')->willReturn($user);
        $users->method('getUserInfoAttributes')->willReturn(['sub' => 'user']);

        return (new UserInfo($users, $tokens, $resourceServer, $this->createMock(ClaimRepositoryInterface::class)))
            ->respondToUserInfoRequest($request, $response);
    }

    public function testDeletedUserIsRejected(): void
    {
        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(9); // access denied: 401

        $this->respond(new Response(), null, $this->createToken());
    }

    public function testDeletedTokenIsRejected(): void
    {
        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(9);

        $this->respond(new Response(), new UserEntity(), null);
    }

    public function testContentTypeIsNotDuplicated(): void
    {
        $response = $this->respond(
            new Response(200, ['Content-Type' => 'application/json']),
            new UserEntity(),
            $this->createToken()
        );

        $this->assertSame(['application/json'], $response->getHeader('Content-Type'));
        $this->assertSame('{"sub":"user"}', (string) $response->getBody());
    }
}
