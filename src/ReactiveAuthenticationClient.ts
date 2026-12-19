import { type TokenProvider } from "./model/TokenProvider.js"

export class ReactiveAuthenticationClient {
    readonly #fetch: typeof globalThis.fetch
    readonly #providers: Iterable<TokenProvider>

    constructor(fetch: typeof globalThis.fetch, providers: Iterable<TokenProvider>) {
        this.#fetch = fetch
        this.#providers = providers
    }

    async fetch(request: Request): Promise<Response> {
        const response = await this.#fetch.call(undefined, request.clone())
        if (response.status !== 401) {
            return response
        }

        const provider = await this.#findProvider(request, response)
        if (provider === undefined) {
            return response
        }

        const upgraded = await provider.upgrade(request, response)
        return this.#fetch.call(undefined, upgraded)
    }

    async #findProvider(request: Request, response: Response): Promise<TokenProvider | undefined> {
        for (const provider of this.#providers) {
            if (await provider.matches(request, response)) {
                return provider
            }
        }

        return undefined
    }
}
