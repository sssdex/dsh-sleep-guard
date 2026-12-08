/**
 * Patterns two rule groups share: the flags that make a command print and
 * return, and the follow-mode flags of the log readers.
 */

export {
    SHORT_CIRCUIT,
    FOLLOW,
    KINDS,
    verdict,
};

/** Flags that make an otherwise long-running command print something and return. */
const SHORT_CIRCUIT = [/^--version$/u, /^--help$/u, /^-v$/u, /^-h$/u];

/** Follow-mode flags shared by the log readers (`-F` is tail's `--follow --retry`). */
const FOLLOW = [/^-f$/u, /^-F$/u, /^--follow(=.*)?$/u];

/**
 * The stable kind of every refusal, and the key its guidance is looked up by.
 *
 * The guidance used to be chosen by substring-matching the reason text itself
 * (`reason.includes('watch')`), which meant a wording change silently dropped a
 * refusal into the generic advice while the tests, asserting the final text,
 * still passed. A kind is decided where the rule fires and never re-read from
 * prose, so wording and advice can change independently.
 */
const KINDS = Object.freeze({
    /** An interactive command, already carrying {@link INTERACTIVE_PREFIX}. */
    INTERACTIVE: 'interactive',
    /** A fixed `sleep`/`Start-Sleep` over the threshold. */
    SLEEP: 'sleep',
    /** A loop whose sleeps add up to a hold. */
    LOOP: 'loop',
    /** `watch`, which re-runs its command forever. */
    WATCH: 'watch',
    /** `tail -f` and the follow-mode log readers. */
    FOLLOW: 'follow',
    /** A dev server that never returns. */
    SERVER: 'server',
    /** A process wait (`Start-Process -Wait`, `Wait-Process`, `.WaitForExit()`). */
    PROCESS: 'process',
    /** `Receive-Job -Wait`, which joins a detached job back into the foreground. */
    RECEIVE: 'receive',
    /** `ping` with no packet count. */
    PING: 'ping',
    /** A blocking wait whose ceiling is too long. */
    WAIT: 'wait',
});

/**
 * One refusal: the stable kind plus the sentence shown to the model.
 *
 * @param {string} kind - one of {@link KINDS}.
 * @param {string} reason - the human-readable reason.
 * @returns {{ kind: string, reason: string }}
 */
function verdict(kind, reason) {
    return Object.freeze({ kind, reason });
}
