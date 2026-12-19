import assert from "node:assert/strict"
import { describe, it } from "node:test"
import * as oauth from "oauth4webapi"
import { toOAuthOptions } from "../src/toOAuthOptions.js"
import { allowInsecureRequests, customFetch } from "../src/model/HttpRequestOptions.js"

describe("toOAuthOptions", () => {
    it("returns empty options for undefined", () => {
        assert.deepEqual(Reflect.ownKeys(toOAuthOptions(undefined)), [])
    })

    it("omits members that are undefined", () => {
        assert.deepEqual(Reflect.ownKeys(toOAuthOptions({ signal: undefined, [customFetch]: undefined, [allowInsecureRequests]: undefined })), [])
    })

    it("maps the signal", () => {
        const signal = new AbortController().signal

        assert.equal(toOAuthOptions({ signal }).signal, signal)
    })

    it("maps customFetch to the oauth4webapi key", () => {
        const fetchImplementation = async () => new Response()
        const result = toOAuthOptions({ [customFetch]: fetchImplementation })

        assert.equal(result[oauth.customFetch], fetchImplementation)
    })

    it("maps allowInsecureRequests to the oauth4webapi key", () => {
        assert.equal(toOAuthOptions({ [allowInsecureRequests]: true })[oauth.allowInsecureRequests], true)
    })
})
