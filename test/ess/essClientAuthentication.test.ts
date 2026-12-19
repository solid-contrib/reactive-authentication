import assert from "node:assert/strict"
import { describe, it } from "node:test"
import * as oauth from "oauth4webapi"
import { essClientSecretBasic } from "../../src/ess/essClientAuthentication.js"

const client: oauth.Client = { client_id: "client id" }
const clientSecret = "secret/+:"

function authorizationHeader(issuer: string) {
    const headers = new Headers()
    const authorizationServer: oauth.AuthorizationServer = { issuer }

    essClientSecretBasic(issuer)(clientSecret)(authorizationServer, client, new URLSearchParams(), headers)

    return headers.get("Authorization")
}

describe("essClientSecretBasic", () => {
    it("does not url encode id and secret for an ESS issuer", () => {
        assert.equal(authorizationHeader("https://login.inrupt.com"), `Basic ${btoa(`${client.client_id}:${clientSecret}`)}`)
    })

    it("url encodes id and secret for other issuers", () => {
        assert.equal(authorizationHeader("https://authorization.example"), `Basic ${btoa(`${encodeURIComponent(client.client_id).replaceAll("%20", "+")}:${encodeURIComponent(clientSecret)}`)}`)
    })
})
