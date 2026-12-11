export function matchAudience(audience: URLPattern, request: Request): boolean {
    if (!audience.test(request.url)) {
        return false
    }

    return true
}
