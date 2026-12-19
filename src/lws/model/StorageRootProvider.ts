/**
 * Finds the storage root of a storage, as needed for {@link https://w3c.github.io/lws-protocol/lws10-oauth/#authorization-discovery-validation LWS10-OAUTH Authorization Discovery Validation}.
 */
export interface StorageRootProvider {
    getStorageRoot(storageUri: string, signal: AbortSignal): Promise<string>,
}
