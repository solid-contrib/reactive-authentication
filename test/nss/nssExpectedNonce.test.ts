import assert from "node:assert/strict"
import { describe, it } from "node:test"
import * as oauth from "oauth4webapi"
import { nssExpectedNonce } from "../../src/nss/nssExpectedNonce.js"

describe("nssExpectedNonce", () => {
    for (const issuer of ["https://datapod.igrant.io", "https://solidweb.org"]) {
        it(`expects no nonce for ${issuer}`, () => {
            assert.equal(nssExpectedNonce(issuer, "nonce"), oauth.expectNoNonce)
        })
    }

    it("expects the nonce for other issuers", () => {
        assert.equal(nssExpectedNonce("https://authorization.example", "nonce"), "nonce")
    })
})
