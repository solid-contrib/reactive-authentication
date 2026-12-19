import * as oauth from "oauth4webapi"
import { type StorageRootProvider } from "./model/StorageRootProvider.js"
import { fetchStorageRoot } from "./storageDescription.js"

/**
 * Requests the storage description with `fetchStorageRoot`.
 */
export class LwsStorageRootProvider implements StorageRootProvider {
    getStorageRoot(storageUri: string, signal: AbortSignal, options?: oauth.HttpRequestOptions<string, any>): Promise<string> {
        return fetchStorageRoot(storageUri, signal, options)
    }
}
