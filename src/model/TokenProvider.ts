import type * as oauth from "oauth4webapi"

export interface TokenProvider {
    matches(request: Request, response: Response): Promise<boolean>,

    upgrade(request: Request, response: Response, options?: oauth.HttpRequestOptions<string, any>): Promise<Request>,
}
