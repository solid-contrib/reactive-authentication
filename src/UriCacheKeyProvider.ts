import { type CacheKeyProvider } from "./model/CacheKeyProvider.js"

export class UriCacheKeyProvider implements CacheKeyProvider {
    async getKey(request: Request): Promise<string> {
        return request.url
    }
}
