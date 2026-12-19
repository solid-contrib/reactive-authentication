export class ValueWithCleanup implements Disposable {
    readonly #cleanup: () => void

    constructor(public readonly value: string, cleanup: () => void) {
        this.#cleanup = cleanup
    }

    [Symbol.dispose](): void {
        this.#cleanup()
    }
}
