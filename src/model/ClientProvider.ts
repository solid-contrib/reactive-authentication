import { type HttpRequestOptions } from "./HttpRequestOptions.js"
import type * as oauth from "oauth4webapi"

export interface ClientProvider {
    getClient(authorizationServer: oauth.AuthorizationServer, redirectUri: string, options?: HttpRequestOptions): Promise<oauth.Client>,
}
