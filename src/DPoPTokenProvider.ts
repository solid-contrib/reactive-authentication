import * as oauth from "oauth4webapi"
import { parseChallenges } from "./parseChallenges.js"
import * as DPoP from "dpop"
import { type CodeProvider } from "./model/CodeProvider.js"
import { type TokenProvider } from "./model/TokenProvider.js"
import { type AuthorizationServerProvider } from "./model/AuthorizationServerProvider.js"
import { type ClientProvider } from "./model/ClientProvider.js"
import { refreshGrant, runAuthorizationCodeGrant } from "./authorizationCodeGrant.js"
import { selectDPoPSigningAlgorithm } from "./selectDPoPSigningAlgorithm.js"
import { type Cache } from "./model/Cache.js"
import { MemoryCache } from "./MemoryCache.js"
import { type IssuerProvider } from "./model/IssuerProvider.js"
import { matchAudience, toAudience } from "./audience.js"
import { type DPoPTokenCacheEntry } from "./model/DPoPTokenCacheEntry.js"
import { type DPoPTokenProviderOptions } from "./model/DPoPTokenProviderOptions.js"

export class DPoPTokenProvider implements TokenProvider {
    readonly #codeProvider: CodeProvider
    readonly #callbackUri: string

    // Keyed by issuer. This assumes Solid-OIDC access tokens (aud "solid"), which are valid at any resource server that trusts the issuer.
    // TODO: Request-specific access tokens (e.g. UMA RPTs, audience-restricted tokens per RFC 8707) require further work: they must not be shared across resources by issuer.
    readonly #cache: Cache<DPoPTokenCacheEntry>
    readonly #authorizationServerProvider: AuthorizationServerProvider
    readonly #clientProvider: ClientProvider
    readonly #issuerProvider: IssuerProvider
    readonly #audience: readonly URLPattern[]

    constructor(options: DPoPTokenProviderOptions) {
        const { callbackUri, codeProvider, issuerProvider, authorizationServerProvider, clientProvider, audience, cache = new MemoryCache } = options

        this.#codeProvider = codeProvider
        this.#callbackUri = callbackUri
        this.#authorizationServerProvider = authorizationServerProvider
        this.#clientProvider = clientProvider
        this.#issuerProvider = issuerProvider
        this.#audience = toAudience(audience)
        this.#cache = cache
    }

    async matches(request: Request, response: Response): Promise<boolean> {
        if (!matchAudience(this.#audience, request, response)) {
            return false
        }

        // Servers (CSS, NSS) advertise only Bearer but accept DPoP-bound tokens, which RFC 9449 § 7.1 permits
        return parseChallenges(response.headers.get("WWW-Authenticate")).some(({ scheme }) => scheme === "dpop" || scheme === "bearer")
    }

    async upgrade(request: Request, _: Response, options?: oauth.HttpRequestOptions<string, any>): Promise<Request> {
        // Form a queue per issuer to never reuse refresh tokens.
        // The token obtained here is reused for every request with the same issuer (see #cache).
        const issuer = await this.#issuerProvider.getIssuer(request)
        const lockName = `DPoPTokenProvider.upgrade[${issuer.href}]`
        const { dpopKey, tokenResult: { access_token } } = await navigator.locks.request(lockName, async _ =>
            await this.#getCachedToken(request, issuer, options))

        const headers = new Headers(request.headers)

        headers.set("DPoP", await DPoP.generateProof(dpopKey, request.url, request.method, undefined, access_token))
        headers.set("Authorization", ["DPoP", access_token].join(" "))

        return new Request(request, { headers })
    }

    async #getCachedToken(request: Request, issuer: URL, options?: oauth.HttpRequestOptions<string, any>): Promise<DPoPTokenCacheEntry> {
        const cached = await this.#cache.getItem(issuer.href)

        // TODO: Support actively refreshing the token
        if (cached !== null) {
            if (!isExpired(cached)) {
                return cached
            }

            const refreshed = await this.#refreshToken(cached, issuer, options)
            if (refreshed !== undefined) {
                await this.#cache.setItem(issuer.href, refreshed)
                return refreshed
            }
        }

        const fresh = await this.#obtainToken(request, issuer, options)
        await this.#cache.setItem(issuer.href, fresh)

        return fresh
    }

    async #obtainToken(request: Request, issuer: URL, options?: oauth.HttpRequestOptions<string, any>): Promise<DPoPTokenCacheEntry> {
        const authorizationServer = await this.#authorizationServerProvider.getAuthorizationServer(issuer, request.signal, options)

        const clientRegistration = await this.#clientProvider.getClient(authorizationServer, this.#callbackUri, request.signal, options)

        const dpopKey = await oauth.generateKeyPair(selectDPoPSigningAlgorithm(authorizationServer), { extractable: false })
        const dpop = oauth.DPoP({}, dpopKey)

        const tokenResult = await runAuthorizationCodeGrant({
            authorizationServer,
            client: clientRegistration,
            codeProvider: this.#codeProvider,
            dpop,
            scopes: ["openid", "webid"],
            options,
            signal: request.signal,
        })

        return { created: Date.now(), tokenResult, dpopKey, client: clientRegistration, authorizationServer }
    }

    async #refreshToken(cached: DPoPTokenCacheEntry, issuer: URL, options?: oauth.HttpRequestOptions<string, any>): Promise<DPoPTokenCacheEntry | undefined> {
        if (cached.tokenResult.refresh_token === undefined) {
            return undefined
        }

        const dpop = oauth.DPoP({}, cached.dpopKey)

        let tokenResult: oauth.TokenEndpointResponse
        try {
            tokenResult = await refreshGrant({
                authorizationServer: cached.authorizationServer,
                client: cached.client,
                refreshToken: cached.tokenResult.refresh_token,
                dpop,
                options,
            })
        } catch (e) {
            await this.#cache.removeItem(issuer.href)

            if (e instanceof oauth.ResponseBodyError && e.error === "invalid_grant") {
                console.debug("Access token could not be refreshed")

                return undefined
            }

            throw e
        }

        // Reuse cached refreshed token if it wasn't rotated (token result didn't have one)
        if (tokenResult.refresh_token === undefined) {
            // Leave rest of token result intact
            tokenResult = { ...tokenResult, refresh_token: cached.tokenResult.refresh_token }
        }

        return { created: Date.now(), tokenResult, dpopKey: cached.dpopKey, client: cached.client, authorizationServer: cached.authorizationServer }
    }
}

function isExpired(tokenData: DPoPTokenCacheEntry) {
    // TODO: Add some headroom (expire a bit before limit)
    // TODO: What to do when `expires_in` is Missing? (optional in https://www.rfc-editor.org/rfc/rfc6749#section-4.2.2)
    return Date.now() - tokenData.created > tokenData.tokenResult.expires_in! * 1_000
}
