import type * as oauth from "oauth4webapi"

export function signalOf(options: oauth.HttpRequestOptions<string, any> | undefined, url: string | URL): AbortSignal {
    const signal = options?.signal
    return typeof signal === "function" ? signal(url.toString()) : signal ?? new AbortController().signal
}
