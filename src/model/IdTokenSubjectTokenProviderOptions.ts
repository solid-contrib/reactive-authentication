import type * as oauth from "oauth4webapi"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import { type Cache } from "./Cache.js"
import { type ClientProvider } from "./ClientProvider.js"
import { type CodeProvider } from "./CodeProvider.js"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type MemoryCache } from "../MemoryCache.js"
import { type IdTokenSubjectTokenCacheEntry } from "./IdTokenSubjectTokenCacheEntry.js"

export type IdTokenSubjectTokenProviderOptions = {
    callbackUri: string,
    codeProvider: CodeProvider,
    /**
     * Resolves the OpenID Provider for a request.
     */
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    clientProvider: ClientProvider,
    /**
     * HTTP options for requests to the authorization server, for example to allow plain HTTP (see `allowInsecureRequests`).
     */
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
    /**
     * Where ID tokens, refresh tokens and DPoP key pairs are kept, keyed by issuer. Defaults to a new {@link MemoryCache} owned by this instance. Never share one cache between clients or users: an entry is a usable credential, so a shared cache lets one client act as another. A persistent cache must hold non-extractable `CryptoKeyPair`s, so use structured storage such as IndexedDB, never `localStorage` or `sessionStorage`.
     */
    cache?: Cache<IdTokenSubjectTokenCacheEntry> | undefined,
}
