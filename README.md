![](https://github.com/limosa-io/openid-connect-server/workflows/CI/badge.svg)
[![LGPL-3.0-only](https://img.shields.io/badge/license-LGPL--3.0--only-green)](LICENSE.md)
[![Latest Stable Version](https://poser.pugx.org/nl.idaas/openid-server/v/stable)](https://packagist.org/packages/nl.idaas/openid-server)
[![Total Downloads](https://poser.pugx.org/nl.idaas/openid-server/downloads)](https://packagist.org/packages/nl.idaas/openid-server)

# PHP OpenID Connect Server

This is an OpenID Connect Server written in PHP, built on top of [thephpleague/oauth2-server](https://github.com/thephpleague/oauth2-server).

It is used by [idaas.nl](https://www.idaas.nl/): (not) yet another identity as a service platform.

This library supports everything that is supported by `thephpleague/oauth2-server`, plus the following specifications

* [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

This library was created by [Arie Timmerman](https://github.com/arietimmerman).

## Installation

~~~
composer require nl.idaas/openid-server
~~~

## Example

Enable the OpenID Connect authorization code and refresh grants on the same server.

~~~.php
// Init our repositories
$scopeRepository = new ScopeRepository(); // instance of ScopeRepositoryInterface
$authCodeRepository = new AuthCodeRepository(); // instance of AuthCodeRepositoryInterface
$refreshTokenRepository = new RefreshTokenRepository(); // instance of RefreshTokenRepositoryInterface

// Specific to this module
$clientRepository = new ClientRepository(); // instance of \League\OAuth2\Server\Repositories\ClientRepositoryInterface
$accessTokenRepository = new AccessTokenRepository(); // instance of \Idaas\OpenID\Repositories\AccessTokenRepositoryInterface
$claimRepository = new ClaimRepository(); // instance of ClaimRepositoryInterface

$privateKey = 'file://path/to/private.key';
//$privateKey = new CryptKey('file://path/to/private.key', 'passphrase'); // if private key has a pass phrase
$encryptionKey = 'lxZFUEsBCJ2Yb14IF2ygAHI5N4+ZAUXXaSeeJm6+twsUmIen'; // generate using base64_encode(random_bytes(32))

// Setup the authorization server
$server = new \League\OAuth2\Server\AuthorizationServer(
    $clientRepository,
    $accessTokenRepository,
    $scopeRepository,
    $privateKey,
    $encryptionKey,
    new \Idaas\OpenID\ResponseTypes\BearerTokenResponse()
);

// OpenID Connect Authorization Code Grant
$grant = new \Idaas\OpenID\Grant\AuthCodeGrant(
    $authCodeRepository,
    $refreshTokenRepository,
    $claimRepository,
    new \Idaas\OpenID\Session($authTime), // when the user logged in (\DateTimeInterface), see below
    new DateInterval('PT10M'), // authorization codes will expire after 10 minutes
    new DateInterval('PT10M') // ID Token will expire after 10 minutes
);

$grant->setRefreshTokenTTL(new \DateInterval('P1M')); // refresh tokens will expire after 1 month

// Enable the authentication code grant on the server
$server->enableGrantType(
    $grant,
    new \DateInterval('PT1H') // access tokens will expire after 1 hour
);

$refresh = new \Idaas\OpenID\Grant\RefreshTokenGrant($refreshTokenRepository, $claimRepository);
$refresh->setRefreshTokenTTL(new \DateInterval('P1M'));
$server->enableGrantType($refresh, new \DateInterval('PT1H'));
~~~

The sixth server argument enables ID token responses. Custom responses must expose
public `setIdToken($idToken)` and `getAccessToken()` methods. The grant checks
these before exchanging an authorization code.

## Time of the login

The ID token tells the client when the user logged in (`auth_time`), and the client
compares it with the `max_age` it asked for. The library doesn't know the login, so
pass its time to `Idaas\OpenID\Session`, or implement `Idaas\OpenID\SessionInterface`.
Without it `auth_time` is the time of the authorization request, and every
authorization looks like a fresh login. Checking `max_age` and `prompt` of the
authentication request before you complete it is up to the application.

## Refreshing requested claims

Register the grant above in place of League's refresh grant. Implement
`Idaas\OpenID\Repositories\AccessTokenRepositoryInterface`. Store the explicit
claims with each access token and return them as `ClaimEntityInterface` objects
from `getAccessToken($id)->getClaims()`. Keep the original scopes and claims
readable after access token expiry while a refresh token is still valid.

Refresh copies only previously requested UserInfo claims, including their
`essential` flags. Removing `openid` drops all explicit claims. When a scope
is removed, claims mapped to it by `getClaimsByScope()` are dropped unless a
remaining scope also grants them. Independently requested claims survive.
UserInfo derives the other claims from the current scopes on each request.

For application-specific restrictions, pass an implementation of
`Idaas\OpenID\Grant\ClaimTransferPolicyInterface` as the third grant argument.
Its `allows($claim, $token)` method can reject an eligible claim. It cannot
add claims or restore removed scopes.

## Usages

* [Laravel OpenID Connect Server](https://github.com/limosa-io/laravel-openid-connect-server)
