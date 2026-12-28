import { type Cache } from "./Cache.js"
import { MemoryCache } from "./MemoryCache.js"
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

export class CachingClientProvider implements ClientProvider {
    readonly #cache: Cache<oauth.Client>
    readonly #original: ClientProvider

    constructor(options: CachingClientProviderOptions) {
        const { original, cache = new MemoryCache } = options

        this.#original = original
        this.#cache = cache
    }

    async getClient(authorizationServer: oauth.AuthorizationServer, redirectUri: string, signal: AbortSignal): Promise<oauth.Client> {
        const cached = await this.#cache.getItem(authorizationServer.issuer)
        if (cached !== null) {
            return cached
        }

        const fresh = await this.#original.getClient(authorizationServer, redirectUri, signal)
        await this.#cache.setItem(authorizationServer.issuer, fresh)
        return fresh
    }
}
