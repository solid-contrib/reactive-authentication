import { type ClientProvider } from "./ClientProvider.js"
import * as oauth from "oauth4webapi"
import { supportsOfflineAccess } from "./supportsOfflineAccess.js"

export type DynamicRegistrationClientProviderOptions = {
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}

export class DynamicRegistrationClientProvider implements ClientProvider {
    readonly #httpRequestOptions: oauth.HttpRequestOptions<string, any> | undefined

    constructor(options: DynamicRegistrationClientProviderOptions = {}) {
        const { httpRequestOptions } = options

        this.#httpRequestOptions = httpRequestOptions
    }

    async getClient(authorizationServer: oauth.AuthorizationServer, redirectUri: string, signal: AbortSignal): Promise<oauth.Client> {
        const metadata = {
            redirect_uris: [redirectUri],
            grant_types: ["authorization_code"],
        }

        if (supportsOfflineAccess(authorizationServer)) {
            metadata.grant_types.push("refresh_token")
        }

        const registrationResponse = await oauth.dynamicClientRegistrationRequest(authorizationServer, metadata, { ...this.#httpRequestOptions, signal })
        const client = await oauth.processDynamicClientRegistrationResponse(registrationResponse)

        return client
    }
}
