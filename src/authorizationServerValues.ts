import * as oauth from "oauth4webapi"
import { ReactiveAuthenticationError } from "./ReactiveAuthenticationError.js"

export function authorizationEndpointOf(authorizationServer: oauth.AuthorizationServer): URL {
    if (authorizationServer.authorization_endpoint === undefined) {
        throw new ReactiveAuthenticationError("Authorization server lacks authorization_endpoint")
    }

    return new URL(authorizationServer.authorization_endpoint)
}
