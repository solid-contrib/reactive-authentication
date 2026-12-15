/**
 * Tells whether both the request and the response that challenged it are inside the audience of a token provider.
 *
 * The request URL is where the token goes, so it must be in the audience ({@link https://www.rfc-editor.org/rfc/rfc6750#section-5.2 RFC 6750 § 5.2}, {@link https://www.rfc-editor.org/rfc/rfc8707#section-2 RFC 8707 § 2}, {@link https://www.rfc-editor.org/rfc/rfc9700#section-2.3 RFC 9700 § 2.3}).
 * After a followed redirect, the response URL is the resource that sent the challenge ({@link https://www.rfc-editor.org/rfc/rfc9110#section-11.6.1 RFC 9110 § 11.6.1}, {@link https://fetch.spec.whatwg.org/#concept-response-url Fetch § response URL}), and protected resource metadata must name that resource ({@link https://www.rfc-editor.org/rfc/rfc9728#section-3.3 RFC 9728 § 3.3}). So a server outside the audience cannot start a sign-in.
 * The request and the response can match different patterns: all patterns name resources that the token provider trusts, so a redirect between two of them is inside the audience.
 *
 * @param audience The resources that the token provider can send tokens to.
 * @param request The request that got the challenge.
 * @param response The challenge.
 */
export function matchAudience(audience: readonly URLPattern[], request: Request, response: Response): boolean {
    if (!audience.some(pattern => pattern.test(request.url))) {
        return false
    }

    if (!audience.some(pattern => pattern.test(response.url))) {
        return false
    }

    return true
}

export function toAudience(audience: Iterable<URLPattern>): readonly URLPattern[] {
    if (audience === undefined) {
        throw new TypeError("The audience must be defined.")
    }

    if (typeof audience[Symbol.iterator] !== "function") {
        throw new TypeError("The audience must be iterable.")
    }

    const patterns = Object.freeze(Array.from(audience))

    if (!patterns.every(pattern => pattern instanceof URLPattern)) {
        throw new TypeError("Each item of the audience must be a URL pattern.")
    }

    if (patterns.length === 0) {
        throw new TypeError("The audience must contain at least one URL pattern.")
    }

    return patterns
}
