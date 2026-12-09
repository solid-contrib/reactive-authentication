import assert from "node:assert/strict"
import {describe, it} from "node:test"
import {BearerTokenProvider} from "../src/BearerTokenProvider.js"
import {ClientCredentialsTokenProvider} from "../src/ClientCredentialsTokenProvider.js"
import {DPoPTokenProvider} from "../src/DPoPTokenProvider.js"
import type {TokenProvider} from "../src/TokenProvider.js"

const audience = new URLPattern({protocol: "https", hostname: "pod.example"})
const challenge = new Response(null, {status: 401, headers: {"WWW-Authenticate": "Bearer"}})
const inside = new Request("https://pod.example/resource")
const outside = new Request("https://evil.example/?x=pod.example")

const providers: Record<string, TokenProvider> = {
    DPoPTokenProvider: new DPoPTokenProvider(undefined!, undefined!, undefined!, undefined!, undefined!, audience),
    BearerTokenProvider: new BearerTokenProvider(undefined!, undefined!, undefined!, undefined!, undefined!, audience),
    ClientCredentialsTokenProvider: new ClientCredentialsTokenProvider("id", "secret", undefined!, undefined!, audience),
}

for (const [name, provider] of Object.entries(providers)) {
    describe(`${name} audience`, () => {
        it("matches a request inside the audience", async () => {
            assert.equal(await provider.matches(inside, challenge), true)
        })

        it("does not match a request outside the audience", async () => {
            assert.equal(await provider.matches(outside, challenge), false)
        })
    })
}
