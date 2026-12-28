/**
 * What {@link TokenExchangeTokenProvider} caches for each authorization server and resource: the access token, its type, when it expires and, for a DPoP-bound token, its DPoP key pair.
 */
export type TokenExchangeCacheEntry = {
    accessToken: string,
    tokenType: string,
    expiresAt: number,
    dpopKey?: CryptoKeyPair,
}
