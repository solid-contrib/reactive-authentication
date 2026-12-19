import assert from "node:assert/strict"
import { describe, it } from "node:test"
import type * as oauth from "oauth4webapi"
import { CachingAuthorizationServerProvider } from "../src/CachingAuthorizationServerProvider.js"
import { MemoryCache } from "../src/MemoryCache.js"
import { type AuthorizationServerProvider } from "../src/model/AuthorizationServerProvider.js"

const issuer = new URL("https://issuer.example")

function countingProvider() {
    const calls: URL[] = []
    const original: AuthorizationServerProvider = {
        async getAuthorizationServer(issuer) {
            calls.push(issuer)
            return { issuer: issuer.href }
        },
    }
    return { original, calls }
}

describe("CachingAuthorizationServerProvider", () => {
    it("passes the options to the original", async () => {
        let received: oauth.HttpRequestOptions<string, any> | undefined
        const requestOptions = {} as oauth.HttpRequestOptions<string, any>
        const provider = new CachingAuthorizationServerProvider({ original: { async getAuthorizationServer(i, _, o) { received = o; return { issuer: i.href } } } })

        await provider.getAuthorizationServer(issuer, new AbortController().signal, requestOptions)

        assert.equal(received, requestOptions)
    })

    it("does not call the original again for the same issuer", async () => {
        const { original, calls } = countingProvider()
        const provider = new CachingAuthorizationServerProvider({ original })

        const first = await provider.getAuthorizationServer(issuer, new AbortController().signal)
        const second = await provider.getAuthorizationServer(issuer, new AbortController().signal)

        assert.equal(first.issuer, "https://issuer.example/")
        assert.equal(second.issuer, "https://issuer.example/")
        assert.equal(calls.length, 1)
    })

    it("uses a cache given in the options", async () => {
        const { original, calls } = countingProvider()
        const cache = new MemoryCache<oauth.AuthorizationServer>
        await cache.setItem(issuer.href, { issuer: "https://cached.example" })
        const provider = new CachingAuthorizationServerProvider({ original, cache })

        const server = await provider.getAuthorizationServer(issuer, new AbortController().signal)

        assert.equal(server.issuer, "https://cached.example")
        assert.equal(calls.length, 0)
    })
})
