import type * as oauth from "oauth4webapi"
import { type SubjectToken } from "./SubjectToken.js"

/**
 * Obtains subject tokens for the user of a request.
 */
export interface SubjectTokenProvider {
    /**
     * Gets a subject token, reusing a cached one while it is valid.
     */
    getSubjectToken(request: Request, signal: AbortSignal, options?: oauth.HttpRequestOptions<string, any>): Promise<SubjectToken>,

    /**
     * Discards a subject token that an authorization server rejected, so that the next call to {@link getSubjectToken} for the same request obtains a new one. A subject token that is no longer the cached one is ignored.
     */
    invalidate(request: Request, subjectToken: SubjectToken): Promise<void>,
}
