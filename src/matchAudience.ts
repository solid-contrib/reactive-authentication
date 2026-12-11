export function matchAudience(audience: URLPattern, request: Request, response: Response): boolean {
    if (!audience.test(request.url)) {
        return false
    }

    if (!audience.test(response.url)) {
        return false
    }

    return true
}
