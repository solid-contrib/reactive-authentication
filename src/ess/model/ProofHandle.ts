import type * as oauth from "oauth4webapi"

export type ProofHandle = oauth.DPoPHandle & {
    addProof(url: URL, headers: Headers, htm: string, accessToken?: string): Promise<void>,
}
