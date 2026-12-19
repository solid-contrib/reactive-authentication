import * as oauth from "oauth4webapi"
import { parseChallenges } from "./parseChallenges.js"
import { type CodeProvider } from "./model/CodeProvider.js"
import { type TokenProvider } from "./model/TokenProvider.js"
import { type IssuerProvider } from "./model/IssuerProvider.js"
import { type AuthorizationServerProvider } from "./model/AuthorizationServerProvider.js"
import { type ClientProvider } from "./model/ClientProvider.js"
import { redirectUriOf, responseTypeOf, clientSecretOf } from "./clientValues.js"
import { authorizationEndpointOf } from "./authorizationServerValues.js"
import { essClientSecretBasic } from "./ess/essClientAuthentication.js"
import { nssBearerExcluded } from "./nss/nssBearerExcluded.js"
import { matchAudience, toAudience } from "./audience.js"
import { type BearerTokenProviderOptions } from "./model/BearerTokenProviderOptions.js"

export class BearerTokenProvider implements TokenProvider {
    readonly #callbackUri: string
    readonly #codeProvider: CodeProvider
    readonly #issuerProvider: IssuerProvider
    readonly #authorizationServerProvider: AuthorizationServerProvider
    readonly #clientProvider: ClientProvider
    readonly #audience: readonly URLPattern[]
    readonly #httpRequestOptions: oauth.HttpRequestOptions<string, any> | undefined

    constructor(options: BearerTokenProviderOptions) {
        const { callbackUri, codeProvider, issuerProvider, authorizationServerProvider, clientProvider, audience, httpRequestOptions } = options

        this.#callbackUri = callbackUri
        this.#codeProvider = codeProvider
        this.#issuerProvider = issuerProvider
        this.#authorizationServerProvider = authorizationServerProvider
        this.#clientProvider = clientProvider
        this.#audience = toAudience(audience)
        this.#httpRequestOptions = httpRequestOptions
    }

    async matches(request: Request, response: Response): Promise<boolean> {
        if (!matchAudience(this.#audience, request, response)) {
            return false
        }

        if (nssBearerExcluded(request)) {
            return false
        }

        return parseChallenges(response.headers.get("WWW-Authenticate")).some(({ scheme }) => scheme === "bearer")
    }

    async upgrade(request: Request): Promise<Request> {
        const issuer = await this.#issuerProvider.getIssuer(request)

        const authorizationServer = await this.#authorizationServerProvider.getAuthorizationServer(issuer, request.signal)

        const clientRegistration = await this.#clientProvider.getClient(authorizationServer, this.#callbackUri, request.signal)
        const redirectUri = redirectUriOf(clientRegistration)
        const responseType = responseTypeOf(clientRegistration)

        let clientAuth = oauth.None()
        if (clientRegistration.token_endpoint_auth_method === "client_secret_basic") {
            // TODO: Should choose based on client/issuer metadata regardles of ESS
            const authenticationMethod = essClientSecretBasic(authorizationServer.issuer)
            clientAuth = authenticationMethod(clientSecretOf(clientRegistration))
        }

        const codeVerifier = oauth.generateRandomCodeVerifier()
        const codeChallenge = await oauth.calculatePKCECodeChallenge(codeVerifier)

        // TODO: support prompt=none
        const authorizationUri = authorizationEndpointOf(authorizationServer)
        authorizationUri.searchParams.set("client_id", clientRegistration.client_id)
        authorizationUri.searchParams.set("redirect_uri", redirectUri)
        authorizationUri.searchParams.set("response_type", responseType)
        authorizationUri.searchParams.set("scope", "openid webid")
        // authorizationUri.searchParams.set("prompt", "consent")
        authorizationUri.searchParams.set("code_challenge", codeChallenge)
        authorizationUri.searchParams.set("code_challenge_method", "S256")

        // igrant (nss) seems to not return nonce
        // let nonce
        // if (authorizationServer.code_challenge_methods_supported?.includes("S256") !== true) {
        //     nonce = oauth.generateRandomNonce()
        //     authorizationUri.searchParams.set("nonce", nonce)
        // }

        using authorizationCodeResponse = await this.#codeProvider.getCode(authorizationUri, request.signal)
        const authorizationCodeParams = oauth.validateAuthResponse(authorizationServer, clientRegistration, new URL(authorizationCodeResponse.value))

        const tokenResponse = await oauth.authorizationCodeGrantRequest(authorizationServer, clientRegistration, clientAuth, authorizationCodeParams, this.#callbackUri, codeVerifier, this.#httpRequestOptions)

        // jwt nonce missing in igrant
        // const tokenResult = await oauth.processAuthorizationCodeResponse(authorizationServer, clientRegistration, tokenResponse, {expectedNonce: nonce})
        const tokenResult = await oauth.processAuthorizationCodeResponse(authorizationServer, clientRegistration, tokenResponse)

        const headers = new Headers(request.headers)

        headers.set("Authorization", ["Bearer", tokenResult.access_token].join(" "))

        return new Request(request, { headers })
    }
}
