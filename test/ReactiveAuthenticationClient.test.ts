import assert from "node:assert/strict"
import { describe, it } from "node:test"
import * as oauth from "oauth4webapi"
import { ReactiveAuthenticationClient } from "../src/ReactiveAuthenticationClient.js"
import { type TokenProvider } from "../src/model/TokenProvider.js"

describe("ReactiveAuthenticationClient", () => {
    it("passes the constructor options to upgrade", async () => {
        let calls = 0
        const fetch = async () => calls++ === 0 ? new Response(null, { status: 401 }) : new Response(null, { status: 200 })
        let received: oauth.HttpRequestOptions<string, any> | undefined
        const options = { [oauth.allowInsecureRequests]: true } as oauth.HttpRequestOptions<string, any>
        const provider: TokenProvider = {
            matches: async () => true,
            upgrade: async (request, _, o) => {
                received = o
                return request
            },
        }

        await new ReactiveAuthenticationClient(fetch, [provider], options).fetch(new Request("https://storage.example/resource"))

        assert.equal(received?.[oauth.allowInsecureRequests], true)
    })

    it("passes the request signal in the options to upgrade", async () => {
        let calls = 0
        const fetch = async () => calls++ === 0 ? new Response(null, { status: 401 }) : new Response(null, { status: 200 })
        let received: oauth.HttpRequestOptions<string, any> | undefined
        let requestSignal: AbortSignal | undefined
        const provider: TokenProvider = {
            matches: async () => true,
            upgrade: async (request, _, o) => {
                received = o
                requestSignal = request.signal
                return request
            },
        }

        await new ReactiveAuthenticationClient(fetch, [provider]).fetch(new Request("https://storage.example/resource"))

        assert.equal(received?.signal, requestSignal)
    })
})
