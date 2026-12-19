import type * as oauth from "oauth4webapi"

export type DynamicRegistrationClientProviderOptions = {
    httpRequestOptions?: oauth.HttpRequestOptions<string, any> | undefined,
}
