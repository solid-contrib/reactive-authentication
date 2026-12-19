import * as oauth from "oauth4webapi"
import { type StorageRootProvider } from "./model/StorageRootProvider.js"
import { type LwsStorageRootProviderOptions } from "./model/LwsStorageRootProviderOptions.js"
import { fetchStorageRoot } from "./storageDescription.js"

/**
 * Requests the storage description with `fetchStorageRoot`.
 */
export class LwsStorageRootProvider implements StorageRootProvider {
    readonly #httpRequestOptions: oauth.HttpRequestOptions<string, any> | undefined

    constructor(options: LwsStorageRootProviderOptions = {}) {
        const { httpRequestOptions } = options

        this.#httpRequestOptions = httpRequestOptions
    }

    getStorageRoot(storageUri: string, signal: AbortSignal): Promise<string> {
        return fetchStorageRoot(storageUri, signal, this.#httpRequestOptions)
    }
}
