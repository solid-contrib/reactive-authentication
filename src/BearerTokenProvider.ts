import * as oauth from "oauth4webapi"
import { parseChallenges } from "./parseChallenges.js"
import { CodeProvider } from "./CodeProvider.js"
import { TokenProvider } from "./TokenProvider.js"
import { type IssuerProvider } from "./IssuerProvider.js"
import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"
import { type ClientProvider } from "./ClientProvider.js"
import { redirectUriOf, responseTypeOf, clientSecretOf } from "./clientValues.js"
import { authorizationEndpointOf } from "./authorizationServerValues.js"
import { matchAudience, toAudience } from "./audience.js"

export type BearerTokenProviderOptions = {
    callbackUri: string,
    codeProvider: CodeProvider,
    issuerProvider: IssuerProvider,
    authorizationServerProvider: AuthorizationServerProvider,
    clientProvider: ClientProvider,
    audience: Iterable<URLPattern>,
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}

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

        // TODO: Remove server idiosyncrasy
        if (request.url.includes(".solidweb.org")) {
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
            const authenticationMethod = authenticationMethodFor(authorizationServer.issuer)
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

function authenticationMethodFor(issuer: string): (clientSecret: string) => oauth.ClientAuth {
    // TODO: Better fingerprinting ESS
    if (issuer.includes("login.inrupt.com")) {
        console.debug("Using token authentication workaround for ESS")
        return NoUrlEncodeClientSecretBasic
    }

    // TODO: Should choose based on client/issuer metadata regardles of ESS
    return oauth.ClientSecretBasic
}
