import type * as oauth from "oauth4webapi"

/**
 * What {@link IdTokenSubjectTokenProvider} caches for each OpenID Provider: the ID token and when it expires, the refresh token, the DPoP key pair that the OpenID Provider bound them to, and the client and authorization server they were obtained from.
 */
export type IdTokenSubjectTokenCacheEntry = {
    idToken: string,
    expiresAt: number,
    refreshToken?: string,
    dpopKey?: CryptoKeyPair,
    client: oauth.Client,
    authorizationServer: oauth.AuthorizationServer,
}
