import type * as oauth from "oauth4webapi"
import { type TokenProvider } from "./model/TokenProvider.js"

export class ReactiveFetchManager extends EventTarget {
    readonly #globalFetch: typeof globalThis.fetch
    readonly #providers: Iterable<TokenProvider>
    readonly #options: oauth.HttpRequestOptions<string, any> | undefined

    constructor(providers: Iterable<TokenProvider>, options?: oauth.HttpRequestOptions<string, any>) {
        super()

        this.#providers = providers
        this.#options = options

        this.#globalFetch = globalThis.fetch
    }

    registerGlobally() {
        globalThis.fetch = this.fetch
    }

    get fetch(): typeof globalThis.fetch {
        return this.#fetch.bind(this)
    }

    async #fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
        const request = new Request(input, init)
        const response = await this.#globalFetch.call(undefined, request.clone())
        if (response.status !== 401) {
            return response
        }

        const provider = await this.#findProvider(request, response)
        if (provider === undefined) {
            return response
        }

        const upgraded = await provider.upgrade(request, response, { ...this.#options, signal: request.signal })
        return this.#globalFetch.call(undefined, upgraded)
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
