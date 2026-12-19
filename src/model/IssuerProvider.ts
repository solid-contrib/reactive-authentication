import { type HttpRequestOptions } from "./HttpRequestOptions.js"

export interface IssuerProvider {
    getIssuer(request: Request, options?: HttpRequestOptions): Promise<URL>,
}
