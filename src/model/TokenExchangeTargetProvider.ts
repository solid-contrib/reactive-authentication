import type * as oauth from "oauth4webapi"
import { type TokenExchangeTarget } from "./TokenExchangeTarget.js"

/**
 * Finds the {@link TokenExchangeTarget} of a request that got a 401 response.
 *
 * @see {@link https://w3c.github.io/lws-protocol/lws10-oauth/#authorization-server-discovery LWS10-OAUTH Authorization Server Discovery}, for an example of how a target can be discovered.
 */
export interface TokenExchangeTargetProvider {
    /**
     * Tells if this provider can find a target for the response. It must be cheap and make no network request.
     */
    matches(request: Request, response: Response): boolean | Promise<boolean>,

    /**
     * Finds the target. It can make network requests.
     *
     * @throws If it cannot find a target.
     */
    getTarget(request: Request, response: Response, signal: AbortSignal, options?: oauth.HttpRequestOptions<string, any>): Promise<TokenExchangeTarget>,
}
