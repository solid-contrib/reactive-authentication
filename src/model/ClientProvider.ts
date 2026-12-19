import type * as oauth from "oauth4webapi"

export interface ClientProvider {
    getClient(authorizationServer: oauth.AuthorizationServer, redirectUri: string, signal: AbortSignal, options?: oauth.HttpRequestOptions<string, any>): Promise<oauth.Client>,
}
