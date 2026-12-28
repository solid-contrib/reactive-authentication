import { toOAuthOptions } from "./toOAuthOptions.js"
import { type HttpRequestOptions } from "./model/HttpRequestOptions.js"
import { type ClientProvider } from "./model/ClientProvider.js"
import * as oauth from "oauth4webapi"
import { supportsOfflineAccess } from "./supportsOfflineAccess.js"

export class DynamicRegistrationClientProvider implements ClientProvider {
    async getClient(authorizationServer: oauth.AuthorizationServer, redirectUri: string, options?: HttpRequestOptions): Promise<oauth.Client> {
        const metadata = {
            redirect_uris: [redirectUri],
            grant_types: ["authorization_code"],
        }

        if (supportsOfflineAccess(authorizationServer)) {
            metadata.grant_types.push("refresh_token")
        }

        const registrationResponse = await oauth.dynamicClientRegistrationRequest(authorizationServer, metadata, toOAuthOptions(options))
        const client = await oauth.processDynamicClientRegistrationResponse(registrationResponse)

        return client
    }
}
