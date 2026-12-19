/**
 * This is the authorization server discovery of the LWS 1.0 Core Working Draft of 2026-03-31 (§ 5.2.1). It is superseded by the {@link https://w3c.github.io/lws-protocol/lws10-oauth/#authorization-server-discovery LWS10-OAUTH authorization server discovery}, which uses the RFC 9728 `resource_metadata` parameter. It is kept for servers that still send `as_uri` and `realm`, such as Inrupt ESS.
 *
 * The parameters of a storage server challenge as defined in {@link https://www.w3.org/TR/2026/WD-lws10-core-20260331/#x5-2-1-authorization-server-discovery LWS 1.0 Core § 5.2.1 Authorization Server Discovery}.
 */
export interface LegacyLwsChallenge {
    /**
     * The issuer of the authorization server that issues access tokens for the storage.
     */
    authorizationServerUri: string,

    /**
     * The protection space of the storage. It is the `resource` of the {@link https://www.w3.org/TR/2026/WD-lws10-core-20260331/#x5-2-3-1-request token exchange request}.
     */
    realm: string,
}
