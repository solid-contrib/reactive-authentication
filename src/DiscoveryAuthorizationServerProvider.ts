import * as oauth from "oauth4webapi"
import { type AuthorizationServerProvider } from "./model/AuthorizationServerProvider.js"
import { type DiscoveryAuthorizationServerProviderOptions } from "./model/DiscoveryAuthorizationServerProviderOptions.js"

export class DiscoveryAuthorizationServerProvider implements AuthorizationServerProvider {
    readonly #algorithm: "oidc" | "oauth2"

    constructor(options: DiscoveryAuthorizationServerProviderOptions = {}) {
        const { algorithm = "oidc" } = options

        this.#algorithm = algorithm
    }

    async getAuthorizationServer(issuer: URL, signal: AbortSignal, options?: oauth.HttpRequestOptions<string, any>): Promise<oauth.AuthorizationServer> {
        const discoveryResponse = await oauth.discoveryRequest(issuer, { ...options, algorithm: this.#algorithm, signal })
        const authorizationServer = await oauth.processDiscoveryResponse(issuer, discoveryResponse)

        return authorizationServer
    }
}
