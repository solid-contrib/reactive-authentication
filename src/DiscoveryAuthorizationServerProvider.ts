import * as oauth from "oauth4webapi"
import { type AuthorizationServerProvider } from "./model/AuthorizationServerProvider.js"
import { type DiscoveryAuthorizationServerProviderOptions } from "./model/DiscoveryAuthorizationServerProviderOptions.js"

export class DiscoveryAuthorizationServerProvider implements AuthorizationServerProvider {
    readonly #httpRequestOptions: oauth.HttpRequestOptions<string, any> | undefined
    readonly #algorithm: "oidc" | "oauth2"

    constructor(options: DiscoveryAuthorizationServerProviderOptions = {}) {
        const { httpRequestOptions, algorithm = "oidc" } = options

        this.#httpRequestOptions = httpRequestOptions
        this.#algorithm = algorithm
    }

    async getAuthorizationServer(issuer: URL, signal: AbortSignal): Promise<oauth.AuthorizationServer> {
        const discoveryResponse = await oauth.discoveryRequest(issuer, { ...this.#httpRequestOptions, algorithm: this.#algorithm, signal })
        const authorizationServer = await oauth.processDiscoveryResponse(issuer, discoveryResponse)

        return authorizationServer
    }
}
