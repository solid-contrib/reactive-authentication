import assert from "node:assert/strict"
import { afterEach, beforeEach, describe, it } from "node:test"
import * as oauth from "oauth4webapi"
import { BearerTokenProvider } from "../src/BearerTokenProvider.js"
import { parseChallenges } from "../src/parseChallenges.js"
import { ReactiveFetchManager } from "../src/ReactiveFetchManager.js"
import { type TokenProvider } from "../src/model/TokenProvider.js"

describe("ReactiveFetchManager", () => {
    const originalFetch = globalThis.fetch

    beforeEach(() => {
        let calls = 0
        globalThis.fetch = async () => calls++ === 0
            ? new Response(null, {
                status: 401,
                headers: {
                    "WWW-Authenticate": 'Bearer realm="https://storage.example", as_uri="https://as.example"',
                    "Link": '<https://storage.example/>; rel="https://www.w3.org/ns/lws#storage"',
                },
            })
            : new Response(null, { status: 200 })
    })

    afterEach(() => {
        globalThis.fetch = originalFetch
    })

    it("passes the 401 response to matches and upgrade", async () => {
        let matched: Response | undefined
        let upgraded: Response | undefined
        const provider: TokenProvider = {
            matches: async (_request, response) => {
                matched = response
                return true
            },
            upgrade: async (request, response) => {
                upgraded = response
                return request
            },
        }

        await new ReactiveFetchManager([provider]).fetch("https://storage.example/resource")

        for (const response of [matched, upgraded]) {
            assert.equal(response?.status, 401)
            assert.deepEqual(parseChallenges(response.headers.get("WWW-Authenticate")), [{
                scheme: "bearer",
                parameters: { realm: "https://storage.example", as_uri: "https://as.example" },
            }])
            assert.equal(response.headers.get("Link"), '<https://storage.example/>; rel="https://www.w3.org/ns/lws#storage"')
        }
    })
})

describe("ReactiveFetchManager with options", () => {
    const originalFetch = globalThis.fetch

    afterEach(() => {
        globalThis.fetch = originalFetch
    })

    it("passes the constructor options to upgrade", async () => {
        let calls = 0
        globalThis.fetch = async () => calls++ === 0 ? new Response(null, { status: 401 }) : new Response(null, { status: 200 })
        let received: oauth.HttpRequestOptions<string, any> | undefined
        const options = { [oauth.allowInsecureRequests]: true } as oauth.HttpRequestOptions<string, any>
        const provider: TokenProvider = {
            matches: async () => true,
            upgrade: async (request, _, o) => {
                received = o
                return request
            },
        }

        await new ReactiveFetchManager([provider], options).fetch("https://storage.example/resource")

        assert.equal(received?.[oauth.allowInsecureRequests], true)
    })

    it("passes the request signal in the options to upgrade", async () => {
        let calls = 0
        globalThis.fetch = async () => calls++ === 0 ? new Response(null, { status: 401 }) : new Response(null, { status: 200 })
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

        await new ReactiveFetchManager([provider]).fetch(new Request("https://storage.example/resource"))

        assert.equal(received?.signal, requestSignal)
    })
})

describe("ReactiveFetchManager with a request outside the audience", () => {
    const originalFetch = globalThis.fetch

    afterEach(() => {
        globalThis.fetch = originalFetch
    })

    it("returns the 401 response unchanged and sends no second request", async () => {
        const requests: Request[] = []
        const challenge = new Response(null, { status: 401, headers: { "WWW-Authenticate": "Bearer" } })
        Object.defineProperty(challenge, "url", { value: "https://evil.example/resource" })
        globalThis.fetch = async input => {
            requests.push(input as Request)
            return challenge
        }
        const provider = new BearerTokenProvider({ callbackUri: undefined!, codeProvider: undefined!, issuerProvider: undefined!, authorizationServerProvider: undefined!, clientProvider: undefined!, audience: [new URLPattern("https://pod.example/alice{/*}?")] })

        const response = await new ReactiveFetchManager([provider]).fetch("https://evil.example/resource")

        assert.equal(response, challenge)
        assert.equal(requests.length, 1)
        assert.equal(requests[0]!.headers.has("Authorization"), false)
        assert.equal(requests[0]!.headers.has("DPoP"), false)
    })
})
