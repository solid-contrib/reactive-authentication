import { type CacheKeyProvider } from "./model/CacheKeyProvider.js"
import { UnrecognizedRequestUriError } from "./UnrecognizedRequestUriError.js"
import { type PatternCacheKeyProviderOptions } from "./model/PatternCacheKeyProviderOptions.js"

export class PatternCacheKeyProvider implements CacheKeyProvider {
    readonly #patterns: readonly URLPattern[]

    constructor(options: PatternCacheKeyProviderOptions) {
        const { patterns } = options
        const copy = Array.from(patterns)

        for (const pattern of copy) {
            if (pattern.pathname !== "*" && !pattern.pathname.endsWith("/*")) {
                // TODO: Throw a specific error type, like elsewhere in the codebase
                throw new TypeError(`Pattern pathname must end in "/*": ${pattern.pathname}`)
            }
        }

        this.#patterns = copy
    }

    async getKey(request: Request): Promise<string> {
        for (const pattern of this.#patterns) {
            const result = pattern.exec(request.url)

            if (result === null) {
                continue
            }

            return PatternCacheKeyProvider.#toKey(request, result)
        }

        throw new UnrecognizedRequestUriError(request)
    }

    static #toKey(request: Request, result: URLPatternResult): string {
        // Path of request URI
        const path = result.pathname.input

        // Keys of unnamed groups are numbers, listed first and in ascending order regardless of named groups
        const indices = Object.keys(result.pathname.groups).filter(key => /^\d+$/.test(key))

        // Constructor ensures pattern ends in unnamed "*", so last unnamed group is text after container
        const rest = result.pathname.groups[indices.at(-1)!] ?? ""

        // Container path ends in / because pattern ends in /*. Empty when pattern is *
        const container = path.slice(0, path.length - rest.length)

        // Empty container means root. Resolving against request URI adds origin
        return new URL(container || "/", request.url).href
    }
}
