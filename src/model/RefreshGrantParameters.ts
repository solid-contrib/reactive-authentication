import { type HttpRequestOptions } from "./HttpRequestOptions.js"
import type * as oauth from "oauth4webapi"

export type RefreshGrantParameters = {
    authorizationServer: oauth.AuthorizationServer,
    client: oauth.Client,
    refreshToken: string,
    dpop?: oauth.DPoPHandle | undefined,
    options?: HttpRequestOptions | undefined,
}
