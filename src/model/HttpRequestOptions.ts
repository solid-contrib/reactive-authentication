import type * as oauth from "oauth4webapi"

/**
 * Key of {@link HttpRequestOptions} that allows requests over plain HTTP (`http:` endpoints).
 *
 * @remarks
 * Deprecated on purpose, so that consumers see the security implication at the call site.
 * Only for local development servers; never use in production.
 * Mirrors {@link oauth.allowInsecureRequests}.
 *
 * @example
 * ```ts
 * new ReactiveFetchManager([provider], { [allowInsecureRequests]: true })
 * ```
 *
 * @see {@link https://github.com/panva/oauth4webapi/blob/main/docs/variables/allowInsecureRequests.md oauth4webapi allowInsecureRequests}
 * @deprecated Only ever use this in local development.
 */
export const allowInsecureRequests: unique symbol = Symbol("allowInsecureRequests")

/**
 * Key of {@link HttpRequestOptions} that overrides the Fetch API implementation used for outbound HTTP requests.
 *
 * @remarks
 * Mirrors {@link oauth.customFetch}.
 *
 * @example
 * ```ts
 * new ReactiveFetchManager([provider], { [customFetch]: (url, init) => fetch(url, init) })
 * ```
 *
 * @see {@link https://github.com/panva/oauth4webapi/blob/main/docs/variables/customFetch.md oauth4webapi customFetch}
 */
export const customFetch: unique symbol = Symbol("customFetch")

export type HttpRequestOptions = {
    /**
     * Aborts the HTTP requests made by the call that receives these options, and any other pending work of that call.
     */
    signal?: AbortSignal | undefined,
    /**
     * Replaces global `fetch` for outbound HTTP requests. The arguments and the result are the same as those of `fetch`.
     *
     * @see {@link customFetch}
     */
    [customFetch]?: ((url: string, options: oauth.CustomFetchOptions<string, any>) => Promise<Response>) | undefined,
    /**
     * Allows requests over plain HTTP (`http:` endpoints). Only for local development.
     *
     * @see {@link allowInsecureRequests}
     * @deprecated Only ever use this in local development.
     */
    [allowInsecureRequests]?: boolean | undefined,
}
