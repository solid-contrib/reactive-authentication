import { ReactiveAuthenticationError } from "./ReactiveAuthenticationError.js"

export class UnrecognizedRequestUriError extends ReactiveAuthenticationError {
    constructor(public request: Request, cause?: any) {
        super("Unrecognized request URI", cause)
        this.name = "UnrecognizedRequestUriError"
    }
}
