import * as oauth from "oauth4webapi"
import { parseChallenges } from "./parseChallenges.js"
import { AuthorizationServer } from "oauth4webapi"
import * as DPoP from "dpop"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import { type TokenProvider } from "./TokenProvider.js"
import { withDPoPNonceRetry } from "./dpopNonce.js"
import { selectDPoPSigningAlgorithm } from "./selectDPoPSigningAlgorithm.js"
import { clientSecretOf } from "./clientValues.js"
import { matchAudience, toAudience } from "./audience.js"

export type ClientCredentialsTokenProviderOptions = {
    clientId: string,
    clientSecret: string,
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    audience: Iterable<URLPattern>,
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}

export class ClientCredentialsTokenProvider implements TokenProvider {
    readonly #clientId: string
    readonly #clientSecret: string
    readonly #issuerProvider: IssuerProvider
    readonly #authorizationServerProvider: AuthorizationServerProvider
    readonly #audience: readonly URLPattern[]
    readonly #httpRequestOptions: oauth.HttpRequestOptions<string, any> | undefined

    constructor(options: ClientCredentialsTokenProviderOptions) {
        const { clientId, clientSecret, issuerProvider, authorizationServerProvider, audience, httpRequestOptions } = options

        this.#clientId = clientId
        this.#clientSecret = clientSecret
        this.#issuerProvider = issuerProvider
        this.#authorizationServerProvider = authorizationServerProvider
        this.#audience = toAudience(audience)
        this.#httpRequestOptions = httpRequestOptions
    }

    async matches(request: Request, response: Response): Promise<boolean> {
        if (!matchAudience(this.#audience, request, response)) {
            return false
        }

        // Servers (CSS, NSS) advertise only Bearer but accept DPoP-bound tokens, which RFC 9449 § 7.1 permits
        return parseChallenges(response.headers.get("WWW-Authenticate")).some(({ scheme }) => scheme === "dpop" || scheme === "bearer")
    }

    async upgrade(request: Request): Promise<Request> {
        const issuer = await this.#issuerProvider.getIssuer(request)

        const authorizationServer = await this.#authorizationServerProvider.getAuthorizationServer(issuer, request.signal)

        const clientRegistration: oauth.Client = { client_id: this.#clientId, client_secret: this.#clientSecret }

        const dpopKey = await oauth.generateKeyPair(selectDPoPSigningAlgorithm(authorizationServer), { extractable: false })
        const dpop = oauth.DPoP({}, dpopKey)

        const tokenResult = await withDPoPNonceRetry(async () => {
            const tokenResponse = await oauth.clientCredentialsGrantRequest(authorizationServer, clientRegistration, this.#getClientAuth(authorizationServer, clientRegistration), { scope: "webid" }, {
                ...this.#httpRequestOptions,
                DPoP: dpop,
                signal: request.signal,
            })

            return await oauth.processClientCredentialsResponse(authorizationServer, clientRegistration, tokenResponse)
        })

        const headers = new Headers(request.headers)

        headers.set("DPoP", await DPoP.generateProof(dpopKey, request.url, request.method, undefined, tokenResult.access_token))
        headers.set("Authorization", ["DPoP", tokenResult.access_token].join(" "))

        return new Request(request, { headers })
    }

    #getClientAuth(authorizationServer: AuthorizationServer, client: oauth.OmitSymbolProperties<oauth.Client>): oauth.ClientAuth {
        // if (authorizationServer.token_endpoint_auth_methods_supported?.includes("client_secret_jwt")) {
        //     return oauth.ClientSecretJwt(clientSecret)
        // }

        // if (authorizationServer.token_endpoint_auth_methods_supported?.includes("client_secret_post")) {
        //     return oauth.ClientSecretPost(clientSecret)
        // }

        if (authorizationServer.token_endpoint_auth_methods_supported?.includes("client_secret_basic")) {
            const clientSecretBasic = clientSecretBasicFor(authorizationServer.issuer)
            return clientSecretBasic(clientSecretOf(client))
        }

        throw new Error("Could not find client authentication method in authorization server metadata")
    }
}

/**
 * A variation of the original from oauth4webapi that does not url encode Id and secret.
 *
 * @remarks PodSpaces (ESS) seems to fail when spec is followed.
 *
 * @see {@link https://github.com/panva/oauth4webapi/blob/b914d175a58a1738b65a360dc2f28d6c0f88a720/src/index.ts#L1777 Original code}
 * @see {@link https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1 RFC 6749 § 2.3.1}
 */
function NoUrlEncodeClientSecretBasic(clientSecret: string): oauth.ClientAuth {
    return function (_, client, __, headers) {
        console.debug("Using non-conforming (no url encoding) client secret basic token authentication")
        headers.set("Authorization", `Basic ${btoa(`${client.client_id}:${clientSecret}`)}`)
    }
}

function clientSecretBasicFor(issuer: string): (clientSecret: string) => oauth.ClientAuth {
    // TODO: Better fingerprinting ESS
    if (issuer.includes("login.inrupt.com")) {
        console.debug("Using token authentication workaround for ESS")
        return NoUrlEncodeClientSecretBasic
    }

    return oauth.ClientSecretBasic
}
