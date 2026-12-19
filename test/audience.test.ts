import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { BearerTokenProvider } from "../src/BearerTokenProvider.js"
import { ClientCredentialsTokenProvider } from "../src/ClientCredentialsTokenProvider.js"
import { DPoPTokenProvider } from "../src/DPoPTokenProvider.js"
import { type TokenProvider } from "../src/model/TokenProvider.js"
import { matchAudience, toAudience } from "../src/audience.js"

const audience = [new URLPattern("https://pod.example/alice{/*}?")]
const inside = new Request("https://pod.example/alice/resource")
const outside = new Request("https://evil.example/?x=pod.example")

function challengeFrom(url: string): Response {
    const response = new Response(null, { status: 401, headers: { "WWW-Authenticate": "Bearer" } })
    Object.defineProperty(response, "url", { value: url })
    return response
}

const providers: Record<string, (audience: Iterable<URLPattern>) => TokenProvider> = {
    DPoPTokenProvider: audience => new DPoPTokenProvider({ callbackUri: undefined!, codeProvider: undefined!, issuerProvider: undefined!, authorizationServerProvider: undefined!, clientProvider: undefined!, audience }),
    BearerTokenProvider: audience => new BearerTokenProvider({ callbackUri: undefined!, codeProvider: undefined!, issuerProvider: undefined!, authorizationServerProvider: undefined!, clientProvider: undefined!, audience }),
    ClientCredentialsTokenProvider: audience => new ClientCredentialsTokenProvider({ clientId: "id", clientSecret: "secret", issuerProvider: undefined!, authorizationServerProvider: undefined!, audience }),
}

for (const [name, create] of Object.entries(providers)) {
    describe(`${name} audience`, () => {
        const provider = create(audience)

        it("throws when the audience is empty", () => {
            assert.throws(() => create([]), TypeError)
        })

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

const twoPatterns = [new URLPattern({ protocol: "https", hostname: "pod.example" }), new URLPattern({ protocol: "https", hostname: "other.example" })]
const otherInsideUri = "https://other.example/resource"

describe("matchAudience", () => {
    it("matches when the request and the response are inside the audience", () => {
        assert.equal(matchAudience(twoPatterns, inside, challengeFrom(inside.url)), true)
    })

    it("does not match when the request is outside the audience", () => {
        assert.equal(matchAudience(twoPatterns, outside, challengeFrom(inside.url)), false)
    })

    it("does not match when the response is outside the audience", () => {
        assert.equal(matchAudience(twoPatterns, inside, challengeFrom(outside.url)), false)
    })

    it("matches when the request and the response are inside different patterns of the audience", () => {
        assert.equal(matchAudience(twoPatterns, inside, challengeFrom(otherInsideUri)), true)
    })

    it("matches when only a later pattern of the audience has the request", () => {
        assert.equal(matchAudience(twoPatterns, new Request(otherInsideUri), challengeFrom(inside.url)), true)
    })
})

describe("matchAudience with a path-limited audience", () => {
    for (const url of [
        "https://pod.example/alice",
        "https://pod.example/alice/resource",
        "https://pod.example:443/alice/resource",
    ]) {
        it(`matches ${url}`, () => {
            assert.equal(matchAudience(audience, new Request(url), challengeFrom(url)), true)
        })
    }

    for (const url of [
        "https://pod.example/alice2",
        "https://pod.example/alicex/resource",
        "https://pod.example/bob/resource",
        "https://pod.example/alice/../bob/resource",
        "https://pod.example/alice/%2e%2e/bob/resource",
        "https://pod.example:8443/alice/resource",
        "http://pod.example/alice/resource",
        "https://pod.example.evil.example/alice/resource",
    ]) {
        it(`does not match ${url}`, () => {
            assert.equal(matchAudience(audience, new Request(url), challengeFrom(url)), false)
        })
    }

    it("does not match a challenge from another port after a redirect", () => {
        assert.equal(matchAudience(audience, inside, challengeFrom("https://pod.example:8443/alice/resource")), false)
    })
})

describe("matchAudience with a wildcard host", () => {
    const pods = [new URLPattern("https://*.pods.example/*")]

    for (const url of ["https://alice.pods.example/resource", "https://alice.bob.pods.example/resource"]) {
        it(`matches ${url}`, () => {
            assert.equal(matchAudience(pods, new Request(url), challengeFrom(url)), true)
        })
    }

    for (const url of ["https://pods.example/resource", "https://evilpods.example/resource", "https://alice.pods.example.evil.example/resource"]) {
        it(`does not match ${url}`, () => {
            assert.equal(matchAudience(pods, new Request(url), challengeFrom(url)), false)
        })
    }
})

describe("matchAudience with an audience in object form", () => {
    const otherPort = "https://pod.example:8443/resource"

    it("matches another port when the pattern does not set the port", () => {
        const anyPort = [new URLPattern({ protocol: "https", hostname: "pod.example" })]
        assert.equal(matchAudience(anyPort, new Request(otherPort), challengeFrom(otherPort)), true)
    })

    it("does not match another port when the pattern sets an empty port", () => {
        const defaultPort = [new URLPattern({ protocol: "https", hostname: "pod.example", port: "" })]
        assert.equal(matchAudience(defaultPort, new Request(otherPort), challengeFrom(otherPort)), false)
    })
})

const onePattern = new URLPattern({ protocol: "https", hostname: "pod.example" })

describe("toAudience", () => {
    it("keeps the patterns of an iterable that can be read only once", () => {
        function* patterns() {
            yield onePattern
        }

        assert.deepEqual(toAudience(patterns()), [onePattern])
    })

    it("returns a frozen array", () => {
        assert.equal(Object.isFrozen(toAudience([onePattern])), true)
    })

    it("does not change when the source array changes", () => {
        const source = [onePattern]
        const audience = toAudience(source)
        source.push(new URLPattern({ protocol: "https", hostname: "evil.example" }))

        assert.equal(audience.length, 1)
    })

    it("throws when the audience is empty", () => {
        assert.throws(() => toAudience([]), TypeError)
    })

    it("throws when the audience is undefined", () => {
        assert.throws(() => toAudience(undefined as unknown as Iterable<URLPattern>), /defined/)
    })

    it("throws when the audience is not iterable", () => {
        assert.throws(() => toAudience(onePattern as unknown as Iterable<URLPattern>), /iterable/)
    })

    it("throws when the audience is a string", () => {
        assert.throws(() => toAudience("https://pod.example/*" as unknown as Iterable<URLPattern>), /Each item/)
    })

    it("throws when an item of the audience is a regular expression", () => {
        assert.throws(() => toAudience([/pod\.example/] as unknown as Iterable<URLPattern>), TypeError)
    })

    it("throws when an item of the audience is missing", () => {
        assert.throws(() => toAudience([onePattern, undefined] as unknown as Iterable<URLPattern>), TypeError)
    })
})
