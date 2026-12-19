import type * as oauth from "oauth4webapi"
import { type CodeProvider } from "./CodeProvider.js"

export type AuthorizationCodeGrantParameters = {
    authorizationServer: oauth.AuthorizationServer,
    client: oauth.Client,
    codeProvider: CodeProvider,
    dpop?: oauth.DPoPHandle,
    scopes: string[],
    options?: oauth.HttpRequestOptions<string, any> | undefined,
    signal: AbortSignal,
}
