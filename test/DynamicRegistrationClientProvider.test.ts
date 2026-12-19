import assert from "node:assert/strict"
import { describe, it } from "node:test"
import * as oauth from "oauth4webapi"
import { DynamicRegistrationClientProvider } from "../src/DynamicRegistrationClientProvider.js"

describe("DynamicRegistrationClientProvider", () => {
    it("sends the registration request with the custom fetch of the options", async () => {
        const urls: string[] = []
        const provider = new DynamicRegistrationClientProvider()
        const options = {
            [oauth.customFetch]: async (url: string) => {
                urls.push(url)
                return Response.json({ client_id: "registered" }, { status: 201 })
            },
        }
        const authorizationServer = { issuer: "https://as.example", registration_endpoint: "https://as.example/register" }

        const client = await provider.getClient(authorizationServer, "https://app.example/callback", new AbortController().signal, options)

        assert.deepEqual(urls, ["https://as.example/register"])
        assert.equal(client.client_id, "registered")
    })
})
