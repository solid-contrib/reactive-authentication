/**
 * What a token exchange asks for: the authorization server that performs it and the resource that the access token is for.
 */
export interface TokenExchangeTarget {
    /**
     * The issuer identifier of the authorization server ({@link https://www.rfc-editor.org/rfc/rfc8414#section-2 RFC 8414 § 2}), which has the token endpoint.
     */
    issuer: string,

    /**
     * The `resource` parameter of the token exchange request ({@link https://www.rfc-editor.org/rfc/rfc8693#section-2.1 RFC 8693 § 2.1}): the URI of the resource that the access token is for.
     */
    resource: string,
}
