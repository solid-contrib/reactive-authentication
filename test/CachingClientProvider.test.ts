import assert from "node:assert/strict"
import { describe, it } from "node:test"
import type * as oauth from "oauth4webapi"
import { CachingClientProvider } from "../src/CachingClientProvider.js"
import { MemoryCache } from "../src/MemoryCache.js"
import { type ClientProvider } from "../src/model/ClientProvider.js"

const authorizationServer: oauth.AuthorizationServer = { issuer: "https://issuer.example" }
const redirectUri = "https://app.example/callback"

function countingProvider() {
    const calls: oauth.AuthorizationServer[] = []
    const original: ClientProvider = {
        async getClient(authorizationServer) {
            calls.push(authorizationServer)
            return { client_id: "fresh" }
        },
    }
    return { original, calls }
}

describe("CachingClientProvider", () => {
    it("passes the options to the original", async () => {
        let received: oauth.HttpRequestOptions<string, any> | undefined
        const requestOptions = {} as oauth.HttpRequestOptions<string, any>
        const provider = new CachingClientProvider({ original: { async getClient(_, __, ___, o) { received = o; return { client_id: "fresh" } } } })

        await provider.getClient(authorizationServer, redirectUri, new AbortController().signal, requestOptions)

        assert.equal(received, requestOptions)
    })

    it("does not call the original again for the same authorization server", async () => {
        const { original, calls } = countingProvider()
        const provider = new CachingClientProvider({ original })

        const first = await provider.getClient(authorizationServer, redirectUri, new AbortController().signal)
        const second = await provider.getClient(authorizationServer, redirectUri, new AbortController().signal)

        assert.equal(first.client_id, "fresh")
        assert.equal(second.client_id, "fresh")
        assert.equal(calls.length, 1)
    })

    it("uses a cache given in the options", async () => {
        const { original, calls } = countingProvider()
        const cache = new MemoryCache<oauth.Client>
        await cache.setItem(authorizationServer.issuer, { client_id: "cached" })
        const provider = new CachingClientProvider({ original, cache })

        const client = await provider.getClient(authorizationServer, redirectUri, new AbortController().signal)

        assert.equal(client.client_id, "cached")
        assert.equal(calls.length, 0)
    })
})
