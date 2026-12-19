import { type HttpRequestOptions } from "./HttpRequestOptions.js"
import type * as oauth from "oauth4webapi"

export interface AuthorizationServerProvider {
    getAuthorizationServer(issuer: URL, options?: HttpRequestOptions): Promise<oauth.AuthorizationServer>,
}
