import { type Cache } from "./Cache.js"
import { type MemoryCache } from "../MemoryCache.js"
import { type ClientProvider } from "./ClientProvider.js"
import type * as oauth from "oauth4webapi"

export type CachingClientProviderOptions = {
    /**
     * The provider whose results are cached.
     */
    original: ClientProvider,
    /**
     * Where results are kept. Defaults to a new {@link MemoryCache} owned by this instance.
     */
    cache?: Cache<oauth.Client> | undefined,
}
