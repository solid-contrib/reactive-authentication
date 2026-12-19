import { type StorageRootProvider } from "./StorageRootProvider.js"

export type LwsTokenExchangeTargetProviderOptions = {
    /**
     * Finds the storage root, for the validation of the discovered storage.
     */
    storageRootProvider: StorageRootProvider,
}
