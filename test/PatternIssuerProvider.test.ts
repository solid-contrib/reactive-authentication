import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { PatternIssuerProvider } from "../src/PatternIssuerProvider.js"
import { UnrecognizedRequestUriError } from "../src/UnrecognizedRequestUriError.js"

describe("PatternIssuerProvider", () => {
    it("returns the result of the first matching mapping", async () => {
        const provider = new PatternIssuerProvider({
            mappings: [
                { pattern: /^https:\/\/other\.example\//, result: "https://other-issuer.example" },
                { pattern: /^https:\/\/rs\.example\//, result: "https://first-issuer.example" },
                { pattern: /^https:\/\/rs\.example\/data/, result: "https://second-issuer.example" },
            ],
        })

        const issuer = await provider.getIssuer(new Request("https://rs.example/data/resource"))

        assert.equal(issuer.href, "https://first-issuer.example/")
    })

    it("uses mappings from a generator for each request", async () => {
        function* mappings() {
            yield { pattern: /^https:\/\/rs\.example\//, result: "https://issuer.example" }
        }
        const provider = new PatternIssuerProvider({ mappings: mappings() })
        const request = new Request("https://rs.example/resource")

        await provider.getIssuer(request)
        const issuer = await provider.getIssuer(request)

        assert.equal(issuer.href, "https://issuer.example/")
    })

    it("is not affected by later changes to the given array", async () => {
        const mappings = [{ pattern: /^https:\/\/rs\.example\//, result: "https://issuer.example" }]
        const provider = new PatternIssuerProvider({ mappings })

        mappings.length = 0
        const issuer = await provider.getIssuer(new Request("https://rs.example/resource"))

        assert.equal(issuer.href, "https://issuer.example/")
    })

    it("throws UnrecognizedRequestUriError when no mapping matches", async () => {
        const provider = new PatternIssuerProvider({
            mappings: [
                { pattern: /^https:\/\/other\.example\//, result: "https://other-issuer.example" },
            ],
        })

        await assert.rejects(
            provider.getIssuer(new Request("https://rs.example/data/resource")),
            UnrecognizedRequestUriError,
        )
    })
})
