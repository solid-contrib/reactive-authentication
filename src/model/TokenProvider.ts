import { type HttpRequestOptions } from "./HttpRequestOptions.js"

export interface TokenProvider {
    matches(request: Request, response: Response): Promise<boolean>,

    upgrade(request: Request, response: Response, options?: HttpRequestOptions): Promise<Request>,
}
