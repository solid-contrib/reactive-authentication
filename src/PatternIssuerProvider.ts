import { IssuerProvider } from "./IssuerProvider.js"
import { UnrecognizedRequestUriError } from "./UnrecognizedRequestUriError.js"

export type PatternMapping = {
    pattern: RegExp,
    result: string,
}

export type PatternIssuerProviderOptions = {
    mappings: Iterable<PatternMapping>,
}

export class PatternIssuerProvider implements IssuerProvider {
    readonly #mappings: readonly PatternMapping[]

    constructor(options: PatternIssuerProviderOptions) {
        const { mappings } = options

        this.#mappings = Array.from(mappings)
    }

    async getIssuer(request: Request): Promise<URL> {
        for (const item of this.#mappings)
            if (item.pattern.test(request.url))
                return new URL(item.result)

        throw new UnrecognizedRequestUriError(request)
    }
}
