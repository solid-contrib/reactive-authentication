import type * as oauth from "oauth4webapi"

/**
 * What {@link DPoPTokenProvider} caches for each key: the token response, its DPoP key pair, and the client and
 * authorization server they were obtained from.
 */
export type DPoPTokenCacheEntry = {
    created: number,
    tokenResult: oauth.TokenEndpointResponse,
    dpopKey: CryptoKeyPair,
    client: oauth.Client,
    authorizationServer: oauth.AuthorizationServer,
}
