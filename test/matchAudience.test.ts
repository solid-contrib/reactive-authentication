import assert from "node:assert/strict"
import {describe, it} from "node:test"
import {matchAudience} from "../src/matchAudience.js"

const audience = new URLPattern({protocol: "https", hostname: "pod.example"})
const inside = "https://pod.example/resource"
const outside = "https://evil.example/?x=pod.example"

function responseFrom(url: string): Response {
    const response = new Response(null, {status: 401})
    Object.defineProperty(response, "url", {value: url})
    return response
}

describe("matchAudience", () => {
    it("matches when the request and the response are inside the audience", () => {
        assert.equal(matchAudience(audience, new Request(inside), responseFrom(inside)), true)
    })

    it("does not match when the request is outside the audience", () => {
        assert.equal(matchAudience(audience, new Request(outside), responseFrom(inside)), false)
    })

    it("does not match when the response is outside the audience", () => {
        assert.equal(matchAudience(audience, new Request(inside), responseFrom(outside)), false)
    })
})
