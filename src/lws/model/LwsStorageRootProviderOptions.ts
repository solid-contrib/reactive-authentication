import type * as oauth from "oauth4webapi"

export type LwsStorageRootProviderOptions = {
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}
