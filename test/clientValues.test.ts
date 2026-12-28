import assert from "node:assert/strict"
import { describe, it } from "node:test"
import type * as oauth from "oauth4webapi"
import { redirectUriOf, responseTypeOf, clientSecretOf } from "../src/clientValues.js"
import { ReactiveAuthenticationError } from "../src/ReactiveAuthenticationError.js"

function client(metadata: Partial<oauth.Client>): oauth.Client {
    return { client_id: "https://app.example/id", ...metadata }
}

describe("redirectUriOf", () => {
    it("returns the first redirect URI", () => {
        assert.equal(redirectUriOf(client({ redirect_uris: ["https://app.example/a", "https://app.example/b"] })), "https://app.example/a")
    })

    it("throws when redirect_uris is missing", () => {
        assert.throws(() => redirectUriOf(client({})), new ReactiveAuthenticationError("Client lacks redirect_uris"))
    })

    it("throws when redirect_uris is not an array", () => {
        assert.throws(() => redirectUriOf(client({ redirect_uris: "https://app.example/a" })), new ReactiveAuthenticationError("Client has malformed redirect_uris"))
    })

    it("throws when redirect_uris has an item that is not a string", () => {
        assert.throws(() => redirectUriOf(client({ redirect_uris: ["https://app.example/a", 1] })), new ReactiveAuthenticationError("Client has malformed redirect_uris"))
    })

    for (const redirectUri of ["", "/callback"]) {
        it(`throws when the redirect URI is not absolute: "${redirectUri}"`, () => {
            assert.throws(() => redirectUriOf(client({ redirect_uris: [redirectUri] })), new ReactiveAuthenticationError("Client has malformed redirect_uris"))
        })
    }

    it("throws when redirect_uris is empty", () => {
        assert.throws(() => redirectUriOf(client({ redirect_uris: [] })), new ReactiveAuthenticationError("Client has empty redirect_uris"))
    })
})

describe("responseTypeOf", () => {
    it("returns the first response type", () => {
        assert.equal(responseTypeOf(client({ response_types: ["code", "code id_token"] })), "code")
    })

    it("defaults to code when response_types is missing", () => {
        assert.equal(responseTypeOf(client({})), "code")
    })

    it("throws when response_types is not an array", () => {
        assert.throws(() => responseTypeOf(client({ response_types: "code" })), new ReactiveAuthenticationError("Client has malformed response_types"))
    })

    it("throws when response_types has an item that is not a string", () => {
        assert.throws(() => responseTypeOf(client({ response_types: ["code", null] })), new ReactiveAuthenticationError("Client has malformed response_types"))
    })

    it("throws when response_types is empty", () => {
        assert.throws(() => responseTypeOf(client({ response_types: [] })), new ReactiveAuthenticationError("Client has empty response_types"))
    })
})

describe("clientSecretOf", () => {
    it("returns the client secret", () => {
        assert.equal(clientSecretOf(client({ client_secret: "secret" })), "secret")
    })

    it("throws when client_secret is missing", () => {
        assert.throws(() => clientSecretOf(client({})), new ReactiveAuthenticationError("Client lacks client_secret"))
    })

    it("throws when client_secret is not a string", () => {
        assert.throws(() => clientSecretOf(client({ client_secret: 1 })), new ReactiveAuthenticationError("Client has malformed client_secret"))
    })
})
