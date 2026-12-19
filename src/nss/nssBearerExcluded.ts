export function nssBearerExcluded(request: Request): boolean {
    // TODO: Remove server idiosyncrasy
    return request.url.includes(".solidweb.org")
}
