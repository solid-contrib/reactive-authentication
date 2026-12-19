import type * as oauth from "oauth4webapi"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"

export type ClientCredentialsTokenProviderOptions = {
    clientId: string,
    clientSecret: string,
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    audience: Iterable<URLPattern>,
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}
