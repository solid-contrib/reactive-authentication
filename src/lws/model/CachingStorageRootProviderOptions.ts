import { type Cache } from "../../model/Cache.js"
import { type MemoryCache } from "../../MemoryCache.js"
import { type StorageRootProvider } from "./StorageRootProvider.js"

export type CachingStorageRootProviderOptions = {
    /**
     * The provider whose results are cached.
     */
    original: StorageRootProvider,
    /**
     * Where results are kept. Defaults to a new {@link MemoryCache} owned by this instance.
     */
    cache?: Cache<string> | undefined,
}
