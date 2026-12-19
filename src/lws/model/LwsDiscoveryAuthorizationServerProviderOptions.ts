import type * as oauth from "oauth4webapi"

export type LwsDiscoveryAuthorizationServerProviderOptions = {
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}
