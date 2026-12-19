import * as oauth from "oauth4webapi"

/**
 * @see {@link https://inrupt.atlassian.net/servicedesk/customer/portal/4/FEEDBACK-445 Bug report}
 * @see {@link https://gist.github.com/langsamu/ac55045a6ddc5893000b722429146b3a#file-iss_missing_error_callback-html Bug repro}
 * @see {@link https://www.rfc-editor.org/rfc/rfc9207#section-2 RFC 9207 § 2}
 */
export function essInteractionRequired(e: unknown) {
    try {
        return ((((e as oauth.OperationProcessingError).cause as any).parameters) as URLSearchParams).get("error") === "interaction_required"
    } catch {
        return false
    }
}
