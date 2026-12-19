import { type Cache } from "./Cache.js"
import { type MemoryCache } from "../MemoryCache.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import type * as oauth from "oauth4webapi"

export type CachingAuthorizationServerProviderOptions = {
    /**
     * The provider whose results are cached.
     */
    original: AuthorizationServerProvider,
    /**
     * Where results are kept. Defaults to a new {@link MemoryCache} owned by this instance.
     */
    cache?: Cache<oauth.AuthorizationServer> | undefined,
}
