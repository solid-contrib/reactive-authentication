/**
 * Tells whether both the request and the response that challenged it are inside the audience of a token provider.
 *
 * The request URL is where the token goes, so it must be in the audience ({@link https://www.rfc-editor.org/rfc/rfc6750#section-5.2 RFC 6750 § 5.2}, {@link https://www.rfc-editor.org/rfc/rfc8707#section-2 RFC 8707 § 2}, {@link https://www.rfc-editor.org/rfc/rfc9700#section-2.3 RFC 9700 § 2.3}).
 * After a followed redirect, the response URL is the resource that sent the challenge ({@link https://www.rfc-editor.org/rfc/rfc9110#section-11.6.1 RFC 9110 § 11.6.1}, {@link https://fetch.spec.whatwg.org/#concept-response-url Fetch § response URL}), and protected resource metadata must name that resource ({@link https://www.rfc-editor.org/rfc/rfc9728#section-3.3 RFC 9728 § 3.3}). So a server outside the audience cannot start a sign-in.
 *
 * @param audience The resources that the token provider can send tokens to.
 * @param request The request that got the challenge.
 * @param response The challenge.
 */
export function matchAudience(audience: URLPattern, request: Request, response: Response): boolean {
    if (!audience.test(request.url)) {
        return false
    }

    if (!audience.test(response.url)) {
        return false
    }

    return true
}
