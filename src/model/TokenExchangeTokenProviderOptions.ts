import type * as oauth from "oauth4webapi"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import { type Cache } from "./Cache.js"
import { type MemoryCache } from "../MemoryCache.js"
import { type SubjectTokenProvider } from "./SubjectTokenProvider.js"
import { type TokenExchangeTargetProvider } from "./TokenExchangeTargetProvider.js"
import { type TokenExchangeCacheEntry } from "./TokenExchangeCacheEntry.js"
import { type TokenExchangeDPoPAdapter } from "./TokenExchangeDPoPAdapter.js"

export type TokenExchangeTokenProviderOptions = {
    /**
     * Finds the authorization server and the resource of a request, and tells which responses it can handle.
     */
    targetProvider: TokenExchangeTargetProvider,
    /**
     * Provides the subject token to exchange.
     */
    subjectTokenProvider: SubjectTokenProvider,
    /**
     * Finds the metadata of the authorization server, which has the token endpoint.
     */
    authorizationServerProvider: AuthorizationServerProvider,
    /**
     * The requests this provider handles. Only these resources can name the authorization server that receives the subject token.
     */
    audience: Iterable<URLPattern>,
    /**
     * HTTP options for requests to the authorization server, for example to allow plain HTTP (see `allowInsecureRequests`).
     */
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
    /**
     * Where access tokens are kept, keyed by authorization server and resource. Defaults to a new {@link MemoryCache} owned by this instance. Never share one cache between clients or users: an entry is a usable credential, so a shared cache lets one client act as another.
     */
    cache?: Cache<TokenExchangeCacheEntry> | undefined,
    /**
     * Changes the DPoP handle of the token request. Defaults to no change.
     */
    dpopAdapter?: TokenExchangeDPoPAdapter | undefined,
}
