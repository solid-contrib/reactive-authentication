import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { authorizationEndpointOf } from "../src/authorizationServerValues.js"
import { ReactiveAuthenticationError } from "../src/ReactiveAuthenticationError.js"

describe("authorizationEndpointOf", () => {
    it("returns the authorization endpoint", () => {
        assert.deepEqual(authorizationEndpointOf({ issuer: "https://as.example", authorization_endpoint: "https://as.example/authorize" }), new URL("https://as.example/authorize"))
    })

    it("throws when authorization_endpoint is missing", () => {
        assert.throws(() => authorizationEndpointOf({ issuer: "https://as.example" }), new ReactiveAuthenticationError("Authorization server lacks authorization_endpoint"))
    })
})
