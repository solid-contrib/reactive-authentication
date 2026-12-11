import assert from "node:assert/strict"
import {describe, it} from "node:test"
import {matchAudience} from "../src/matchAudience.js"

const audience = new URLPattern({protocol: "https", hostname: "pod.example"})
const inside = "https://pod.example/resource"
const outside = "https://evil.example/?x=pod.example"

describe("matchAudience", () => {
    it("matches when the request is inside the audience", () => {
        assert.equal(matchAudience(audience, new Request(inside)), true)
    })

    it("does not match when the request is outside the audience", () => {
        assert.equal(matchAudience(audience, new Request(outside)), false)
    })
})
