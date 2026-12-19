import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { CachingIssuerProvider } from "../src/CachingIssuerProvider.js"
import { MemoryCache } from "../src/MemoryCache.js"
import { type IssuerProvider } from "../src/model/IssuerProvider.js"
import { type HttpRequestOptions } from "../src/model/HttpRequestOptions.js"
import { type CacheKeyProvider } from "../src/model/CacheKeyProvider.js"

const cacheKeyProvider: CacheKeyProvider = {
    async getKey(request) {
        return new URL(request.url).origin
    },
}

function countingProvider() {
    const calls: Request[] = []
    const received: (HttpRequestOptions | undefined)[] = []
    const original: IssuerProvider = {
        async getIssuer(request, options) {
            calls.push(request)
            received.push(options)
            return new URL("https://issuer.example")
        },
    }
    return { original, calls, received }
}

describe("CachingIssuerProvider", () => {
    it("does not call the original again for the same key", async () => {
        const { original, calls } = countingProvider()
        const provider = new CachingIssuerProvider({ original, cacheKeyProvider })

        const first = await provider.getIssuer(new Request("https://rs.example/a"))
        const second = await provider.getIssuer(new Request("https://rs.example/b"))

        assert.equal(first.href, "https://issuer.example/")
        assert.equal(second.href, "https://issuer.example/")
        assert.equal(calls.length, 1)
    })

    it("uses a cache given in the options", async () => {
        const { original, calls } = countingProvider()
        const cache = new MemoryCache<URL>
        await cache.setItem("https://rs.example", new URL("https://cached.example"))
        const provider = new CachingIssuerProvider({ original, cacheKeyProvider, cache })

        const issuer = await provider.getIssuer(new Request("https://rs.example/a"))

        assert.equal(issuer.href, "https://cached.example/")
        assert.equal(calls.length, 0)
    })

    it("passes the options to the original", async () => {
        const { original, received } = countingProvider()
        const provider = new CachingIssuerProvider({ original, cacheKeyProvider })
        const options = { signal: new AbortController().signal }

        await provider.getIssuer(new Request("https://rs.example/a"), options)

        assert.equal(received[0], options)
    })
})
