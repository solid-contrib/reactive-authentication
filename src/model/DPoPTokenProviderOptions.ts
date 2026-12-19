import type * as oauth from "oauth4webapi"
import { type CodeProvider } from "./CodeProvider.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import { type ClientProvider } from "./ClientProvider.js"
import { type Cache } from "./Cache.js"
import { type MemoryCache } from "../MemoryCache.js"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type DPoPTokenCacheEntry } from "./DPoPTokenCacheEntry.js"

export type DPoPTokenProviderOptions = {
    callbackUri: string,
    codeProvider: CodeProvider,
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    clientProvider: ClientProvider,
    audience: Iterable<URLPattern>,
    /**
     * HTTP options for requests to the authorization server, for example to allow plain HTTP (see `allowInsecureRequests`).
     */
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
    /**
     * Where tokens, refresh tokens and DPoP key pairs are kept, keyed by issuer. Defaults to a new
     * {@link MemoryCache} owned by this instance. Never share one cache between clients or users: an entry is a usable
     * credential, so a shared cache lets one client act as another. A persistent cache must hold non-extractable
     * `CryptoKeyPair`s, so use structured storage such as IndexedDB, never `localStorage` or `sessionStorage`.
     */
    cache?: Cache<DPoPTokenCacheEntry> | undefined,
}
