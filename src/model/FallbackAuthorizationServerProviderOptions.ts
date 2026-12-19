import { type AuthorizationServerProvider } from "./AuthorizationServerProvider.js"

export type FallbackAuthorizationServerProviderOptions = {
    primary: AuthorizationServerProvider,
    fallback: AuthorizationServerProvider,
}
