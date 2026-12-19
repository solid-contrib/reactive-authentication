import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { PatternCacheKeyProvider } from "../src/PatternCacheKeyProvider.js"
import { UnrecognizedRequestUriError } from "../src/UnrecognizedRequestUriError.js"

describe("PatternCacheKeyProvider", () => {
    it("returns the container of the matching pattern as key", async () => {
        const provider = new PatternCacheKeyProvider({
            patterns: [
                new URLPattern({ protocol: "https", hostname: "rs.example", pathname: "/:pod/*" }),
            ],
        })

        const key = await provider.getKey(new Request("https://rs.example/alice/data/file"))

        assert.equal(key, "https://rs.example/alice/")
    })

    it("throws TypeError when a pattern pathname does not end in /*", () => {
        assert.throws(
            () => new PatternCacheKeyProvider({
                patterns: [new URLPattern({ protocol: "https", hostname: "rs.example", pathname: "/data" })],
            }),
            TypeError,
        )
    })

    it("is not affected by changes to the array after construction", async () => {
        const patterns = [
            new URLPattern({ protocol: "https", hostname: "rs.example", pathname: "/:pod/*" }),
        ]
        const provider = new PatternCacheKeyProvider({ patterns })

        patterns.length = 0

        const key = await provider.getKey(new Request("https://rs.example/alice/data"))
        assert.equal(key, "https://rs.example/alice/")
        await assert.rejects(provider.getKey(new Request("https://other.example/alice/data")), UnrecognizedRequestUriError)
    })
})
