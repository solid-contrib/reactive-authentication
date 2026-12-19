import type * as oauth from "oauth4webapi"

export type RefreshGrantParameters = {
    authorizationServer: oauth.AuthorizationServer,
    client: oauth.Client,
    refreshToken: string,
    dpop?: oauth.DPoPHandle,
    options?: oauth.HttpRequestOptions<string, any> | undefined,
}
