import { type HttpRequestOptions } from "./HttpRequestOptions.js"
import { type SubjectToken } from "./SubjectToken.js"

/**
 * Obtains subject tokens for the user of a request.
 */
export interface SubjectTokenProvider {
    /**
     * Gets a subject token, reusing a cached one while it is valid.
     */
    getSubjectToken(request: Request, options?: HttpRequestOptions): Promise<SubjectToken>,

    /**
     * Discards a subject token that an authorization server rejected, so that the next call to {@link getSubjectToken} for the same request obtains a new one. A subject token that is no longer the cached one is ignored.
     */
    invalidate(request: Request, subjectToken: SubjectToken, options?: HttpRequestOptions): Promise<void>,
}
