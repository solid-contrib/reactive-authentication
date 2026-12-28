import { type IssuerProvider } from "./IssuerProvider.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"

export type ClientCredentialsTokenProviderOptions = {
    clientId: string,
    clientSecret: string,
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    audience: Iterable<URLPattern>,
}
