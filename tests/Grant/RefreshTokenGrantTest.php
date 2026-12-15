<?php

namespace IdaasTests\Grant;

use Idaas\OpenID\Entities\AccessTokenEntityInterface;
use Idaas\OpenID\Grant\ClaimTransferPolicyInterface;
use Idaas\OpenID\Grant\RefreshTokenGrant;
use Idaas\OpenID\Repositories\AccessTokenRepositoryInterface;
use Idaas\OpenID\Repositories\ClaimRepositoryInterface;
use IdaasTests\Stubs\ClaimEntity;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

class RefreshTokenGrantTest extends TestCase
{
    private AuthorizationServer $server;
    private CryptTraitStub $crypt;
    private array $tokens = [];
    private array $revoked = [];
    private array $reads = [];

    protected function setUp(): void
    {
        $this->crypt = new CryptTraitStub();
        $clients = $this->createMock(ClientRepositoryInterface::class);
        $clients->method('getClientEntity')->willReturnCallback(function ($id) {
            $client = new ClientEntity();
            $client->setIdentifier($id);
            $client->setConfidential();
            return $client;
        });
        $clients->method('validateClient')->willReturnCallback(fn ($id, $secret) => $secret === 'secret');

        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->method('getScopeEntityByIdentifier')->willReturnCallback([$this, 'scope']);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $tokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $tokens->method('getNewToken')->willReturnCallback(function ($client, $scopes, $user) {
            $token = new AccessTokenEntity();
            $token->setClient($client);
            $token->setUserIdentifier($user);
            foreach ($scopes as $scope) {
                $token->addScope($scope);
            }
            return $token;
        });
        $tokens->method('getAccessToken')->willReturnCallback(function ($id) {
            $this->reads[] = $id;
            return $this->tokens[$id] ?? null;
        });
        $tokens->method('revokeAccessToken')->willReturnCallback(function ($id) {
            unset($this->tokens[$id]);
        });
        $tokens->method('storeClaims')->willReturnCallback(function ($token, $claims) {
            $this->store($token->getIdentifier(), $token->getScopes(), $claims);
        });

        $refresh = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refresh->method('getNewRefreshToken')->willReturnCallback(fn () => new RefreshTokenEntity());
        $refresh->method('isRefreshTokenRevoked')->willReturnCallback(fn ($id) => isset($this->revoked[$id]));
        $refresh->method('revokeRefreshToken')->willReturnCallback(function ($id) {
            $this->revoked[$id] = true;
        });

        $claims = $this->createMock(ClaimRepositoryInterface::class);
        $claims->method('getClaimsByScope')->willReturnCallback(
            fn ($scope) => $scope->getIdentifier() === 'email' ? [new ClaimEntity('email')] : []
        );
        $policy = $this->createMock(ClaimTransferPolicyInterface::class);
        $policy->method('allows')->willReturnCallback(fn ($claim) => $claim->getIdentifier() !== 'private');
        $this->server = new AuthorizationServer(
            $clients, $tokens, $scopes,
            'file://' . __DIR__ . '/../../vendor/league/oauth2-server/tests/Stubs/private.key',
            $this->crypt->getKey()
        );
        $this->server->enableGrantType(new RefreshTokenGrant($refresh, $claims, $policy));
        $this->store('old', [$this->scope('openid'), $this->scope('email')], [
            new ClaimEntity('nickname', 'userinfo', true),
            new ClaimEntity('email'),
            new ClaimEntity('private'),
            new ClaimEntity('name', 'id_token'),
        ]);
    }

    public function scope($id): ScopeEntity
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier($id);
        return $scope;
    }

    private function store($id, $scopes, $claims): void
    {
        $token = $this->createMock(AccessTokenEntityInterface::class);
        $token->method('getScopes')->willReturn($scopes);
        $token->method('getClaims')->willReturn($claims);
        $this->tokens[$id] = $token;
    }

    private function encrypted(array $overrides = []): string
    {
        return $this->crypt->doEncrypt(json_encode($overrides + [
            'client_id' => 'client', 'user_id' => '123', 'scopes' => ['openid', 'email'],
            'refresh_token_id' => 'original', 'access_token_id' => 'old', 'expire_time' => time() + 300,
        ]));
    }

    private function refresh(string $encrypted, array $params = []): array
    {
        $request = (new ServerRequest('POST', '/'))->withParsedBody($params + [
            'grant_type' => 'refresh_token', 'refresh_token' => $encrypted,
            'client_id' => 'client', 'client_secret' => 'secret',
        ]);
        $response = $this->server->respondToAccessTokenRequest($request, new Response());
        $result = json_decode((string) $response->getBody(), true);
        $payload = json_decode($this->crypt->doDecrypt($result['refresh_token']), true);
        return [$result['refresh_token'], $this->tokens[$payload['access_token_id']] ?? null];
    }

    public function testRotationAndNarrowing(): void
    {
        [$first, $token] = $this->refresh($this->encrypted(), ['claims' => '{"userinfo":{"extra":null}}']);
        self::assertArrayNotHasKey('old', $this->tokens);
        self::assertSame(['nickname', 'email'], array_map(fn ($c) => $c->getIdentifier(), $token->getClaims()));
        [$second, $token] = $this->refresh($first, ['scope' => 'openid']);
        self::assertCount(1, $token->getClaims());
        self::assertSame('nickname', $token->getClaims()[0]->getIdentifier());
        self::assertTrue($token->getClaims()[0]->getEssential());
        [, $again] = $this->refresh($second);
        self::assertSame($token->getClaims(), $again->getClaims());
        [, $empty] = $this->refresh($this->encrypted(['access_token_id' => 'other', 'refresh_token_id' => 'other']));
        self::assertNull($empty);
        $this->expectException(OAuthServerException::class);
        $this->refresh($first);
    }

    public function testRemovingOpenIdDropsAllClaims(): void
    {
        [, $token] = $this->refresh($this->encrypted(), ['scope' => 'email']);
        self::assertNull($token);
    }

    public function testInvalidRefreshCannotTransferClaims(): void
    {
        foreach ([
            [$this->encrypted(['expire_time' => time() - 60]), []],
            [$this->encrypted(), ['client_id' => 'other']],
            [$this->encrypted(), ['client_secret' => 'incorrect']],
            ['invalid', []],
        ] as [$refresh, $params]) {
            try {
                $this->refresh($refresh, $params);
                self::fail('Refresh must fail');
            } catch (OAuthServerException $e) {
                self::assertSame([], $this->reads);
                self::assertSame([], $this->revoked);
            }
        }

        $this->expectException(OAuthServerException::class);
        $this->refresh($this->encrypted(), ['scope' => 'openid admin']);
    }
}
