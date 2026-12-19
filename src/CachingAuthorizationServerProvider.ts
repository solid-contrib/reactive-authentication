import { type HttpRequestOptions } from "./model/HttpRequestOptions.js"
import { type Cache } from "./model/Cache.js"
import { MemoryCache } from "./MemoryCache.js"
import { type AuthorizationServerProvider } from "./model/AuthorizationServerProvider.js"
import type * as oauth from "oauth4webapi"
import { type CachingAuthorizationServerProviderOptions } from "./model/CachingAuthorizationServerProviderOptions.js"

export class CachingAuthorizationServerProvider implements AuthorizationServerProvider {
    readonly #cache: Cache<oauth.AuthorizationServer>
    readonly #original: AuthorizationServerProvider

    constructor(options: CachingAuthorizationServerProviderOptions) {
        const { original, cache = new MemoryCache } = options

        this.#original = original
        this.#cache = cache
    }

    async getAuthorizationServer(issuer: URL, options?: HttpRequestOptions): Promise<oauth.AuthorizationServer> {
        const key = issuer.href
        const cached = await this.#cache.getItem(key)
        if (cached !== null) {
            return cached
        }

        const fresh = await this.#original.getAuthorizationServer(issuer, options)
        await this.#cache.setItem(key, fresh)
        return fresh
    }
}
