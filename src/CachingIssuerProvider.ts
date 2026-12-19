import { type Cache } from "./model/Cache.js"
import { MemoryCache } from "./MemoryCache.js"
import { type IssuerProvider } from "./model/IssuerProvider.js"
import { type HttpRequestOptions } from "./model/HttpRequestOptions.js"
import { type CacheKeyProvider } from "./model/CacheKeyProvider.js"
import { type CachingIssuerProviderOptions } from "./model/CachingIssuerProviderOptions.js"

export class CachingIssuerProvider implements IssuerProvider {
    readonly #cache: Cache<URL>
    readonly #original: IssuerProvider
    readonly #cacheKeyProvider: CacheKeyProvider

    constructor(options: CachingIssuerProviderOptions) {
        const { original, cacheKeyProvider, cache = new MemoryCache } = options

        this.#original = original
        this.#cacheKeyProvider = cacheKeyProvider
        this.#cache = cache
    }

    async getIssuer(request: Request, options?: HttpRequestOptions): Promise<URL> {
        const key = await this.#cacheKeyProvider.getKey(request)
        return await navigator.locks.request(`CachingIssuerProvider.getIssuer[${key}]`, async () => {
            const cached = await this.#cache.getItem(key)
            if (cached !== null) {
                return cached
            }

            const fresh = await this.#original.getIssuer(request, options)
            await this.#cache.setItem(key, fresh)
            return fresh
        })
    }
}
