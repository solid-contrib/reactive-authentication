import assert from "node:assert/strict"
import {describe, it} from "node:test"
import {BearerTokenProvider} from "../src/BearerTokenProvider.js"
import {ClientCredentialsTokenProvider} from "../src/ClientCredentialsTokenProvider.js"
import {DPoPTokenProvider} from "../src/DPoPTokenProvider.js"
import type {TokenProvider} from "../src/TokenProvider.js"
import {matchAudience} from "../src/audience.js"

const audience = new URLPattern({protocol: "https", hostname: "pod.example"})
const inside = new Request("https://pod.example/resource")
const outside = new Request("https://evil.example/?x=pod.example")

function challengeFrom(url: string): Response {
    const response = new Response(null, {status: 401, headers: {"WWW-Authenticate": "Bearer"}})
    Object.defineProperty(response, "url", {value: url})
    return response
}

const providers: Record<string, TokenProvider> = {
    DPoPTokenProvider: new DPoPTokenProvider(undefined!, undefined!, undefined!, undefined!, undefined!, audience),
    BearerTokenProvider: new BearerTokenProvider(undefined!, undefined!, undefined!, undefined!, undefined!, audience),
    ClientCredentialsTokenProvider: new ClientCredentialsTokenProvider("id", "secret", undefined!, undefined!, audience),
}

for (const [name, provider] of Object.entries(providers)) {
    describe(`${name} audience`, () => {
        it("matches a request inside the audience", async () => {
            assert.equal(await provider.matches(inside, challengeFrom(inside.url)), true)
        })

        it("does not match a request outside the audience", async () => {
            assert.equal(await provider.matches(outside, challengeFrom(outside.url)), false)
        })

        it("does not match a challenge from outside the audience after a redirect", async () => {
            assert.equal(await provider.matches(inside, challengeFrom(outside.url)), false)
        })

        it("does not match a request outside the audience redirected into the audience", async () => {
            assert.equal(await provider.matches(outside, challengeFrom(inside.url)), false)
        })
    })
}

describe("matchAudience", () => {
    it("matches when the request and the response are inside the audience", () => {
        assert.equal(matchAudience(audience, inside, challengeFrom(inside.url)), true)
    })

    it("does not match when the request is outside the audience", () => {
        assert.equal(matchAudience(audience, outside, challengeFrom(inside.url)), false)
    })

    it("does not match when the response is outside the audience", () => {
        assert.equal(matchAudience(audience, inside, challengeFrom(outside.url)), false)
    })
})
