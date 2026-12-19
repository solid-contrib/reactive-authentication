import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { essInteractionRequired } from "../../src/ess/essInteractionRequired.js"

function processingError(error: string) {
    return Object.assign(new Error("processing error"), { cause: { parameters: new URLSearchParams({ error }) } })
}

describe("essInteractionRequired", () => {
    it("is true for the ESS missing iss error shape with interaction_required", () => {
        assert.equal(essInteractionRequired(processingError("interaction_required")), true)
    })

    it("is false for other errors in the same shape", () => {
        assert.equal(essInteractionRequired(processingError("access_denied")), false)
    })

    it("is false for errors without the shape", () => {
        assert.equal(essInteractionRequired(new Error("other")), false)
        assert.equal(essInteractionRequired(undefined), false)
    })
})
