import { NamedNodeAs, OptionalFrom, TermWrapper } from "@rdfjs/wrapper"

export class WebIdAgent extends TermWrapper {
    get oidcIssuer(): URL | undefined {
        return OptionalFrom.subjectPredicate(this, "http://www.w3.org/ns/solid/terms#oidcIssuer", NamedNodeAs.url)
    }
}
