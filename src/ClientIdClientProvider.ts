import { type ClientProvider } from "./model/ClientProvider.js"
import * as oauth from "oauth4webapi"
import { signalOf } from "./signalOf.js"
import { type ClientIdClientProviderOptions } from "./model/ClientIdClientProviderOptions.js"

export class ClientIdClientProvider implements ClientProvider {
    readonly #clientIdDocumentUri: URL

    constructor(options: ClientIdClientProviderOptions) {
        const { clientIdDocumentUri } = options

        this.#clientIdDocumentUri = clientIdDocumentUri
    }

    async getClient(_: oauth.AuthorizationServer, __: string, options?: oauth.HttpRequestOptions<string, any>): Promise<oauth.Client> {
        const response = await fetch(this.#clientIdDocumentUri, { signal: signalOf(options, this.#clientIdDocumentUri) })
        return await response.json()
    }
}
