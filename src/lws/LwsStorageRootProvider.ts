import { type HttpRequestOptions } from "../model/HttpRequestOptions.js"
import { type StorageRootProvider } from "./model/StorageRootProvider.js"
import { fetchStorageRoot } from "./storageDescription.js"

/**
 * Requests the storage description with `fetchStorageRoot`.
 */
export class LwsStorageRootProvider implements StorageRootProvider {
    getStorageRoot(storageUri: string, options?: HttpRequestOptions): Promise<string> {
        return fetchStorageRoot(storageUri, options)
    }
}
