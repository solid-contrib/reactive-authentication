import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { nssBearerExcluded } from "../../src/nss/nssBearerExcluded.js"

describe("nssBearerExcluded", () => {
    it("excludes solidweb.org resources", () => {
        assert.equal(nssBearerExcluded(new Request("https://alice.solidweb.org/")), true)
    })

    it("does not exclude other resources", () => {
        assert.equal(nssBearerExcluded(new Request("https://storage.example/")), false)
    })
})
