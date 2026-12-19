import { type HttpRequestOptions } from "./HttpRequestOptions.js"

export interface CodeProvider {
    // TODO: Document dispose cleaning up e.g. closing window
    getCode(authorizationUri: URL, options?: HttpRequestOptions): Promise<Disposable & { get value(): string }>,
}
