import * as oauth from "oauth4webapi"
import { allowInsecureRequests, customFetch, type HttpRequestOptions } from "./model/HttpRequestOptions.js"

/**
 * @internal
 */
export function toOAuthOptions(options: HttpRequestOptions | undefined): oauth.HttpRequestOptions<string, any> {
    const result: oauth.HttpRequestOptions<string, any> = {}

    if (options?.signal !== undefined) {
        result.signal = options.signal
    }

    const fetchImplementation = options?.[customFetch]
    if (fetchImplementation !== undefined) {
        result[oauth.customFetch] = fetchImplementation
    }

    const insecure = options?.[allowInsecureRequests]
    if (insecure !== undefined) {
        result[oauth.allowInsecureRequests] = insecure
    }

    return result
}
