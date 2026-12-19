import { type HttpRequestOptions } from "./model/HttpRequestOptions.js"
import { type Cache } from "./model/Cache.js"
import { MemoryCache } from "./MemoryCache.js"
import { type ClientProvider } from "./model/ClientProvider.js"
import type * as oauth from "oauth4webapi"
import { type CachingClientProviderOptions } from "./model/CachingClientProviderOptions.js"

export class CachingClientProvider implements ClientProvider {
    readonly #cache: Cache<oauth.Client>
    readonly #original: ClientProvider

    constructor(options: CachingClientProviderOptions) {
        const { original, cache = new MemoryCache } = options

        this.#original = original
        this.#cache = cache
    }

    async getClient(authorizationServer: oauth.AuthorizationServer, redirectUri: string, options?: HttpRequestOptions): Promise<oauth.Client> {
        const cached = await this.#cache.getItem(authorizationServer.issuer)
        if (cached !== null) {
            return cached
        }

        const fresh = await this.#original.getClient(authorizationServer, redirectUri, options)
        await this.#cache.setItem(authorizationServer.issuer, fresh)
        return fresh
    }
}
