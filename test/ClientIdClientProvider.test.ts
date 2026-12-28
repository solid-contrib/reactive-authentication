import assert from "node:assert/strict"
import { describe, it } from "node:test"
import type * as oauth from "oauth4webapi"
import { ClientIdClientProvider } from "../src/ClientIdClientProvider.js"

describe("ClientIdClientProvider", () => {
    it("fetches the client ID document and returns it", async t => {
        const clientIdDocumentUri = new URL("https://client.example/id.jsonld")
        const document = { client_id: clientIdDocumentUri.href }
        const requested: unknown[] = []
        t.mock.method(globalThis, "fetch", async (input: unknown) => {
            requested.push(input)
            return Response.json(document)
        })

        const provider = new ClientIdClientProvider({ clientIdDocumentUri })
        const client = await provider.getClient({ issuer: "https://issuer.example" } as oauth.AuthorizationServer, "https://resource.example", new AbortController().signal)

        assert.deepEqual(client, document)
        assert.deepEqual(requested, [clientIdDocumentUri])
    })
})
