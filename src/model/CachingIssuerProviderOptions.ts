import { type Cache } from "./Cache.js"
import { type MemoryCache } from "../MemoryCache.js"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type CacheKeyProvider } from "./CacheKeyProvider.js"

export type CachingIssuerProviderOptions = {
    /**
     * The provider whose results are cached.
     */
    original: IssuerProvider,
    /**
     * Turns a request into the key its issuer is cached under.
     */
    cacheKeyProvider: CacheKeyProvider,
    /**
     * Where results are kept. Defaults to a new {@link MemoryCache} owned by this instance.
     */
    cache?: Cache<URL> | undefined,
}
