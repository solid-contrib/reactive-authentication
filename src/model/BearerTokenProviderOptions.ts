import { type CodeProvider } from "./CodeProvider.js"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import { type ClientProvider } from "./ClientProvider.js"

export type BearerTokenProviderOptions = {
    callbackUri: string,
    codeProvider: CodeProvider,
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    clientProvider: ClientProvider,
    audience: Iterable<URLPattern>,
}
