import type * as oauth from "oauth4webapi"
import { type Cache } from "../model/Cache.js"
import { MemoryCache } from "../MemoryCache.js"
import { type StorageRootProvider } from "./model/StorageRootProvider.js"
import { type CachingStorageRootProviderOptions } from "./model/CachingStorageRootProviderOptions.js"

/**
 * Keeps the storage root of each storage, keyed by the storage URI, so that a storage description is requested once. A client can cache a storage description, as stated in {@link https://w3c.github.io/lws-protocol/lws10-oauth/#authorization-discovery-validation LWS10-OAUTH Authorization Discovery Validation}.
 */
export class CachingStorageRootProvider implements StorageRootProvider {
    readonly #cache: Cache<string>
    readonly #original: StorageRootProvider

    constructor(options: CachingStorageRootProviderOptions) {
        const { original, cache = new MemoryCache } = options

        this.#original = original
        this.#cache = cache
    }

    async getStorageRoot(storageUri: string, signal: AbortSignal, options?: oauth.HttpRequestOptions<string, any>): Promise<string> {
        const cached = await this.#cache.getItem(storageUri)
        if (cached !== null) {
            return cached
        }

        const fresh = await this.#original.getStorageRoot(storageUri, signal, options)
        await this.#cache.setItem(storageUri, fresh)
        return fresh
    }
}
