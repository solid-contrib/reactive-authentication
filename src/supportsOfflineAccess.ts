import * as oauth from "oauth4webapi"

export function supportsOfflineAccess(authorizationServer: oauth.AuthorizationServer) {
    return authorizationServer.scopes_supported === undefined || authorizationServer.scopes_supported.includes("offline_access")
}
