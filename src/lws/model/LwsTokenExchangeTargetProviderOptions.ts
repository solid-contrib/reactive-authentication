import type * as oauth from "oauth4webapi"
import { type StorageRootProvider } from "./StorageRootProvider.js"

export type LwsTokenExchangeTargetProviderOptions = {
    /**
     * Finds the storage root, for the validation of the discovered storage.
     */
    storageRootProvider: StorageRootProvider,
    /**
     * HTTP options for the discovery requests, for example to allow plain HTTP (see `allowInsecureRequests`).
     */
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}
