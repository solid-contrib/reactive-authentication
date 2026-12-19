import type * as oauth from "oauth4webapi"

export interface CodeProvider {
    // TODO: Document dispose cleaning up e.g. closing window
    getCode(authorizationUri: URL, options?: oauth.HttpRequestOptions<string, any>): Promise<Disposable & { get value(): string }>,
}
