import type * as oauth from "oauth4webapi"
import { type SubjectToken } from "./SubjectToken.js"

/**
 * Changes the DPoP handle of a token exchange request, for an authorization server that wants more than {@link https://www.rfc-editor.org/rfc/rfc9449#section-5 RFC 9449 § 5} in the proof of a token request.
 */
export type TokenExchangeDPoPAdapter = (handle: oauth.DPoPHandle, subjectToken: SubjectToken) => oauth.DPoPHandle
