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
