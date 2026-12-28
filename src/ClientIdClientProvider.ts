import { type ClientProvider } from "./ClientProvider.js"
import * as oauth from "oauth4webapi"

export type ClientIdClientProviderOptions = {
    clientIdDocumentUri: URL,
}

export class ClientIdClientProvider implements ClientProvider {
    readonly #clientIdDocumentUri: URL

    constructor(options: ClientIdClientProviderOptions) {
        const { clientIdDocumentUri } = options

        this.#clientIdDocumentUri = clientIdDocumentUri
    }

    async getClient(_: oauth.AuthorizationServer, __: string, signal: AbortSignal): Promise<oauth.Client> {
        const response = await fetch(this.#clientIdDocumentUri, { signal })
        return await response.json()
    }
}
