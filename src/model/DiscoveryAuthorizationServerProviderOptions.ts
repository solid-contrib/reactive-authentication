import type * as oauth from "oauth4webapi"

export type DiscoveryAuthorizationServerProviderOptions = {
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
    algorithm?: "oidc" | "oauth2" | undefined,
}
