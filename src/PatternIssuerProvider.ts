import { type HttpRequestOptions } from "./model/HttpRequestOptions.js"
import { type IssuerProvider } from "./model/IssuerProvider.js"
import { UnrecognizedRequestUriError } from "./UnrecognizedRequestUriError.js"
import { type PatternMapping } from "./model/PatternMapping.js"
import { type PatternIssuerProviderOptions } from "./model/PatternIssuerProviderOptions.js"

export class PatternIssuerProvider implements IssuerProvider {
    readonly #mappings: readonly PatternMapping[]

    constructor(options: PatternIssuerProviderOptions) {
        const { mappings } = options

        this.#mappings = Array.from(mappings)
    }

    async getIssuer(request: Request, _?: HttpRequestOptions): Promise<URL> {
        for (const item of this.#mappings)
            if (item.pattern.test(request.url))
                return new URL(item.result)

        throw new UnrecognizedRequestUriError(request)
    }
}
