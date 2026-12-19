import * as oauth from "oauth4webapi"

export function nssExpectedNonce(issuer: string, nonce: string): string | typeof oauth.expectNoNonce {
    // TODO: Expose or configure or fingerprint NSS
    if (issuer === "https://datapod.igrant.io" || issuer === "https://solidweb.org") {
        return oauth.expectNoNonce
    }

    return nonce
}
