import type * as oauth from "oauth4webapi"

export interface AuthorizationServerProvider {
    getAuthorizationServer(issuer: URL, options?: oauth.HttpRequestOptions<string, any>): Promise<oauth.AuthorizationServer>,
}
