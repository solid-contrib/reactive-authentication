import * as oauth from "oauth4webapi"
import { ReactiveAuthenticationError } from "./ReactiveAuthenticationError.js"

export function redirectUriOf(client: oauth.Client): string {
    if (client.redirect_uris === undefined) {
        throw new ReactiveAuthenticationError("Client lacks redirect_uris")
    }

    if (!isStringArray(client.redirect_uris)) {
        throw new ReactiveAuthenticationError("Client has malformed redirect_uris")
    }

    const [redirectUri] = client.redirect_uris
    if (redirectUri === undefined) {
        throw new ReactiveAuthenticationError("Client has empty redirect_uris")
    }

    // https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2
    if (URL.parse(redirectUri) === null) {
        throw new ReactiveAuthenticationError("Client has malformed redirect_uris")
    }

    return redirectUri
}

export function responseTypeOf(client: oauth.Client): string {
    // https://www.rfc-editor.org/rfc/rfc7591#section-2
    if (client.response_types === undefined) {
        return "code"
    }

    if (!isStringArray(client.response_types)) {
        throw new ReactiveAuthenticationError("Client has malformed response_types")
    }

    const [responseType] = client.response_types
    if (responseType === undefined) {
        throw new ReactiveAuthenticationError("Client has empty response_types")
    }

    return responseType
}

export function clientSecretOf(client: oauth.Client): string {
    if (client.client_secret === undefined) {
        throw new ReactiveAuthenticationError("Client lacks client_secret")
    }

    if (typeof client.client_secret !== "string") {
        throw new ReactiveAuthenticationError("Client has malformed client_secret")
    }

    return client.client_secret
}

function isStringArray(value: unknown): value is string[] {
    if (!Array.isArray(value)) {
        return false
    }

    if (!value.every(item => typeof item === "string")) {
        return false
    }

    return true
}
