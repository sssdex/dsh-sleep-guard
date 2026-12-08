/**
 * Delays: `sleep`/`Start-Sleep`, a `ping` with no count, follow-mode readers,
 * dev servers, and loops whose sleeps add up to a hold.
 */

import { PACKAGE_MANAGERS, hasArg } from '../parse.js';
import { SHORT_CIRCUIT, KINDS, verdict } from './shared.js';
import { dropComments } from '../text.js';
import { formatSeconds } from '../format.js';

export {
    toSeconds,
    sleepSeconds,
    pingBounded,
    pingCountSeconds,
    processWaitReason,
    waitForExitReason,
    timeoutSeconds,
    transferSeconds,
    devServerReason,
    START_SLEEP,
    loopReason,
    powerShellLoopReason,
    detachedSpans,
};

const UNIT_SECONDS = Object.freeze({ '': 1, s: 1, m: 60, h: 3600, d: 86400 });

/** PowerShell accepts any unambiguous prefix of `-Seconds` / `-Milliseconds`. */
const SECOND_FLAG = /^-(?:s|se|sec|seco|secon|second|seconds)(?:[:=](.*))?$/iu;

const MILLI_FLAG = /^-(?:m|mi|mil|mill|milli|millis|millise|millisec|milliseco|millisecond|milliseconds)(?:[:=](.*))?$/iu;

/**
 * Parse a delay written the way `sleep` and `Start-Sleep` accept it.
 *
 * @param {string} text - a bare number, optionally with a POSIX unit suffix.
 * @returns {number | null} seconds, or null when the text is not a literal delay.
 */
function toSeconds(text) {
    const match = /^(\d+(?:\.\d+)?(?:e[+-]?\d+)?)([smhd]?)$/iu.exec(text ?? '');
    if (match === null) return null;
    const value = Number(match[1]);
    const unit = UNIT_SECONDS[(match[2] ?? '').toLowerCase()];
    if (!Number.isFinite(value) || unit === undefined) return null;
    return value * unit;
}

/**
 * The foreground delay a `sleep` / `Start-Sleep` invocation asks for.
 *
 * Handles the flag form (`-Seconds 60`, `-Milliseconds:30000`, the `-s` / `-m`
 * prefixes PowerShell allows) and the positional form (`Start-Sleep 60`). A
 * non-literal argument such as `$t` is not evaluated, which fails open.
 *
 * @param {string[]} args
 * @returns {number | null} seconds, or null when no literal delay is present.
 */
function sleepSeconds(args) {
    for (let i = 0; i < args.length; i += 1) {
        const token = args[i];
        for (const [pattern, scale] of [[SECOND_FLAG, 1], [MILLI_FLAG, 0.001]]) {
            const match = pattern.exec(token);
            if (match === null) continue;
            const seconds = toSeconds(match[1] ?? args[i + 1]);
            return seconds === null ? null : seconds * scale;
        }
        if (!token.startsWith('-')) return toSeconds(token);
    }
    return null;
}

/** `ping` flags that bound the run: a numeric count, joined or separate. */
const PING_COUNT_FLAGS = new Set(['-c', '-n', '--count']);

/**
 * The packet count a `ping` invocation states, or null when it states none.
 *
 * Windows spells the count `-n 4`; MSYS/Linux spells it `-c 4`. A bare `-n`
 * with no number after it is the Linux "numeric output" flag, which does not
 * bound the run, so the value has to be read rather than the flag alone.
 *
 * The count is also a hold: `ping -n 600` sends 600 echoes a second apart, which
 * is ten minutes of a frozen turn even though the run is "bounded". Reading the
 * number lets the caller compare it with its own threshold.
 *
 * @param {string[]} args
 * @returns {number | null} the packet count, or null when none is stated.
 */
function pingCountSeconds(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (PING_COUNT_FLAGS.has(arg) && /^\d+$/u.test(args[i + 1] ?? '')) return Number(args[i + 1]);
        const joined = /^-[cn](\d+)$/u.exec(arg);
        if (joined !== null) return Number(joined[1]);
        if (arg.startsWith('--count=') && /^\d+$/u.test(arg.slice('--count='.length))) {
            return Number(arg.slice('--count='.length));
        }
    }
    return null;
}

/**
 * Whether a `ping` invocation is bounded without an explicit count.
 *
 * The two `ping` implementations disagree here, so the rule is per platform:
 *
 * - Windows `ping.exe` sends four echoes and returns on its own (measured
 *   3035 ms for `ping 127.0.0.1`); only `-t` runs until interrupted. An
 *   unreachable host costs about 15 s, still under the 20 s threshold.
 * - MSYS/Linux `ping` runs until interrupted unless `-c` bounds it.
 *
 * `-h` / `--help` / `-V` / `--version` print usage and return in milliseconds on
 * both, and were the one false refusal found in the real command corpus.
 *
 * @param {string[]} args
 * @param {string} platform - `process.platform` of the running host.
 * @returns {boolean} whether the invocation ends on its own.
 */
function pingBounded(args, platform) {
    if (hasArg(args, [/^--?h(?:elp)?$/u, /^--version$/u, /^-V$/u, /^-\?$/u])) return true;
    if (pingCountSeconds(args) !== null) return true;
    return platform === 'win32' && !args.includes('-t');
}

/**
 * The timeout a `-Timeout` argument states, in seconds, or null.
 *
 * PowerShell takes the value joined (`-Timeout:30`) or separate
 * (`-Timeout 30`), and treats it as seconds. A value that is not a literal is
 * not evaluated: the call is then judged as if it stated no ceiling, which is
 * what the rule refuses.
 *
 * @param {string[]} args
 * @returns {number | null}
 */
function timeoutFlagSeconds(args) {
    for (let i = 0; i < args.length; i += 1) {
        const joined = /^-Timeout[:=](\S+)$/iu.exec(args[i]);
        if (joined !== null) return toSeconds(joined[1]);
        if (/^-Timeout$/iu.test(args[i])) {
            return /^\d+(?:\.\d+)?$/u.test(args[i + 1] ?? '') ? Number(args[i + 1]) : null;
        }
    }
    return null;
}

/**
 * The reason a process-waiting command holds the turn, if any.
 *
 * `Start-Process -Wait`, `Wait-Process` and `Wait-Job` hold the turn exactly
 * like a `sleep`, but with no duration in the text: a hung process waits
 * forever. The family was invisible to an earlier version, which read
 * `Start-Process` as an ordinary word — the reported shape was a build
 * followed by a `-Wait` run whose output is collected at the end.
 *
 * A `-Timeout` bounds the wait, but only if the number it states is short: the
 * earlier rule read the flag alone, so `Wait-Process -Timeout 600` — ten
 * minutes of a frozen turn — counted as bounded. The value is now compared with
 * the same threshold as every other foreground hold.
 *
 * @param {string} word - lower-cased command word.
 * @param {string[]} args - the arguments after the command word.
 * @param {number} minSeconds - shortest foreground hold worth refusing.
 * @returns {{ kind: string, reason: string } | null} a verdict, or null when the
 *   wait is bounded short enough.
 */
function processWaitReason(word, args, minSeconds) {
    // `-Wait` alone waits; `-Wait:$false` / `-Wait:0` does not, and `-Wait:$true`
    // does. Reading the joined value keeps the two apart.
    const hasFlag = (name) => args.some((arg) => {
        const match = new RegExp(`^-${name}(?::(\\S+))?$`, 'iu').exec(arg);
        if (match === null) return false;
        const value = match[1];
        return value === undefined || !/^(?:\$false|0|false)$/iu.test(value);
    });
    const seconds = timeoutFlagSeconds(args);

    if (word === 'start-process') {
        // `-NoNewWindow -Wait -PassThru` is the shape agents write to run a
        // program and read its exit code; without `-Wait` it returns at once.
        if (!hasFlag('Wait')) return null;
        if (seconds === null) return verdict(KINDS.PROCESS, 'a `Start-Process -Wait` with no timeout that lasts as long as the process does');
        if (seconds >= minSeconds) return verdict(KINDS.PROCESS, `a Start-Process -Wait bounded at ${formatSeconds(seconds)}, which still holds the turn`);
        return null;
    }
    if (word === 'receive-job') {
        // `Receive-Job -Wait` collects the output only after every job finishes,
        // which pulls a detached 300 s sleep back into the foreground. Without
        // `-Wait` it returns what the job has so far and does not block.
        return hasFlag('Wait')
            ? verdict(KINDS.RECEIVE, 'a `Receive-Job -Wait` that waits for the job to finish')
            : null;
    }
    if (word === 'wait-process' || word === 'wait-job' || word === 'wait-event') {
        // `-Timeout` bounds the wait; without it the cmdlet waits forever.
        if (seconds === null) return verdict(KINDS.PROCESS, 'a `Wait-Process`/`Wait-Job`/`Wait-Event` with no timeout that waits forever');
        if (seconds >= minSeconds) return verdict(KINDS.PROCESS, `a ${formatSeconds(seconds)} process wait`);
        return null;
    }
    return null;
}

/** A `.WaitForExit(…)` in a segment, as a regex over prepared text. */
const WAIT_FOR_EXIT = /\.\s*WaitForExit\s*\(\s*([^()]{0,64})\)/giu;

/**
 * The reason a `.WaitForExit(…)` call holds the turn, if any.
 *
 * `WaitForExit()` with no argument waits as long as the process runs. The
 * argument form is milliseconds, so `WaitForExit(600000)` is ten minutes — the
 * earlier rule accepted any call that carried a number.
 *
 * A non-literal argument is not evaluated and is left alone, the same way a
 * `sleep $t` is: guessing at a value the text does not state refuses work that
 * may be perfectly short.
 *
 * @param {string} text - prepared command text.
 * @param {number} minSeconds - shortest foreground hold worth refusing.
 * @returns {{ kind: string, reason: string } | null}
 */
function waitForExitReason(text, minSeconds) {
    for (const match of text.matchAll(WAIT_FOR_EXIT)) {
        const arg = (match[1] ?? '').trim();
        if (arg === '') return verdict(KINDS.PROCESS, 'a `WaitForExit()` call with no timeout that lasts as long as the process does');
        if (!/^\d+(?:\.\d+)?$/u.test(arg)) continue;
        const seconds = Number(arg) / 1000;
        if (seconds >= minSeconds) return verdict(KINDS.PROCESS, `a WaitForExit(${arg}) that can hold the turn for ${formatSeconds(seconds)}`);
    }
    return null;
}

/**
 * The wait a `timeout` command states, in seconds, or null.
 *
 * The name is shared by two unrelated tools, and both freeze the turn for the
 * duration they name: Windows `timeout /t 300` is a three-hundred-second pause,
 * and POSIX `timeout 300 cmd` holds the foreground for thirty seconds more than
 * the guard allows even when `cmd` finishes instantly and up to ten minutes when
 * it hangs. Reading only the promise that the command stops ("it is bounded")
 * accepted both.
 *
 * @param {string[]} args
 * @returns {number | null}
 */
function timeoutSeconds(args) {
    for (let i = 0; i < args.length; i += 1) {
        const joined = /^[/-]t[:=](\d+(?:\.\d+)?)$/iu.exec(args[i]);
        if (joined !== null) return Number(joined[1]);
        if (/^[/-]t$/iu.test(args[i])) {
            return /^\d+(?:\.\d+)?$/u.test(args[i + 1] ?? '') ? Number(args[i + 1]) : null;
        }
    }
    // POSIX `timeout [-k N] [-s SIG] DURATION command`; the duration is the first
    // word that is not an option and not the value of one. `timeout -k 5 600 cmd`
    // used to read `5` as the duration and allow ten minutes.
    let i = 0;
    while (i < args.length) {
        const arg = args[i];
        if (arg === '') { i += 1; continue; }
        if (arg === '-k' || arg === '--kill-after' || arg === '-s' || arg === '--signal') { i += 2; continue; }
        if (arg.startsWith('--kill-after=') || arg.startsWith('--signal=')) { i += 1; continue; }
        if (arg.startsWith('-')) { i += 1; continue; }
        return toSeconds(arg);
    }
    return null;
}

/**
 * The transfer ceiling a `curl`/`wget` invocation states, in seconds, or null.
 *
 * Both tools wait without a bound by default, which is why an explicit long
 * ceiling is the same hold as a `sleep`: `curl --max-time 600` sits for ten
 * minutes even when the server never answers. Only the options that bound the
 * *whole* transfer are read: `--connect-timeout` bounds one phase, and curl's
 * `-T` uploads a file, so it is not a timeout at all.
 *
 * @param {string} word - lower-cased command word (`curl` or `wget`).
 * @param {string[]} args
 * @returns {number | null}
 */
function transferSeconds(word, args) {
    const flags = word === 'curl'
        ? new Set(['--max-time', '-m'])
        : new Set(['-T', '--timeout']);
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        const joined = /^([^=]+)=(.*)$/u.exec(arg);
        if (joined !== null && flags.has(joined[1])) {
            const seconds = toSeconds(joined[2]);
            if (seconds !== null) return seconds;
            continue;
        }
        if (flags.has(arg)) {
            const seconds = toSeconds(args[i + 1]);
            if (seconds !== null) return seconds;
            i += 1;
        }
    }
    return null;
}

/** Script names that start a long-running dev server. */
const DEV_SCRIPTS = new Set(['start', 'dev', 'serve', 'watch']);

/** `vite` subcommands that build and exit. */
const VITE_ONE_SHOT = new Set(['build', 'optimize']);

/**
 * Whether a command starts a dev server that never returns on its own.
 *
 * @param {string} word - lower-cased command word.
 * @param {string[]} args
 * @returns {{ kind: string, reason: string } | null} a verdict, or null when the
 *   command returns.
 */
function devServerReason(word, args) {
    const server = verdict(KINDS.SERVER, 'a dev server that never returns');
    if (word === 'vite') {
        if (hasArg(args, SHORT_CIRCUIT)) return null;
        const sub = args.find(arg => !arg.startsWith('-')) ?? '';
        return VITE_ONE_SHOT.has(sub) ? null : server;
    }
    if (word === 'nodemon') {
        return hasArg(args, SHORT_CIRCUIT) ? null : server;
    }
    if (word === 'webpack') {
        return args.includes('serve') ? server : null;
    }
    if (PACKAGE_MANAGERS.has(word)) {
        const positional = args.filter(arg => !arg.startsWith('-'));
        const first = positional[0] ?? '';
        const script = first === 'run' || first === 'run-script' ? positional[1] ?? '' : first;
        return DEV_SCRIPTS.has(script) ? server : null;
    }
    return null;
}

/** `Start-Sleep` anywhere in a command, including inside a PowerShell block. */
const START_SLEEP = /(?:^|[;&|({\n]|\s)Start-Sleep(?=\s|$)([^\n;|&}]*)/giu;

/**
 * How far past a loop head the `do` may sit, and how far past the `do` the
 * `done` may sit, in characters.
 *
 * Both windows used to be narrow (300 and 2000), and a loop that exceeded either
 * was invisible to this pass *and* to the per-segment pass, so a generated
 * `for` over a long list with a `sleep` in the body was allowed outright. They
 * are wider now, and bounded by {@link LOOP_HEAD_BUDGET} rather than by length:
 * the rescans this pass can ask for are capped, so a wider window costs nothing
 * on a pathological text.
 */
const LOOP_HEADER_CHARS = 4096;

const LOOP_BODY_CHARS = 16384;

/**
 * A `for`/`while`/`until` loop body that reaches a foreground `sleep N`.
 *
 * `segments()` runs first and splits `do sleep 30; done` at its separators, so
 * the body is already in pieces by the time a per-segment check sees it. What
 * those pieces still share is the loop that encloses them, which is why the loop
 * is matched on the whole text before segmenting.
 *
 * The iteration count is only read when it is written literally: `$(seq 1 40)`
 * or a plain word list. `while true` has no count, so one pass is assumed — the
 * command is still refused, because a loop whose sleep is already over the
 * threshold blocks at least that long per pass.
 */
const LOOP_SLEEP = new RegExp(
    `\\b(?:for|while|until)\\b([\\s\\S]{0,${LOOP_HEADER_CHARS}}?)\\bdo\\b([\\s\\S]{0,${LOOP_BODY_CHARS}}?)\\bdone\\b`,
    'giu',
);

/** Loop heads the loop pass may scan before the rest of the text is skipped. */
const LOOP_HEAD_BUDGET = 64;

/** One `for`/`while`/`until` head, counted to bound the loop pass's rescans. */
const LOOP_HEAD = /\b(?:for|while|until)\b/giu;

/**
 * A foreground `sleep N` inside a loop body: not in a comment.
 *
 * Whether the sleep is backgrounded is decided by the caller, not here: the
 * same `sleep 30 &` is harmless in `sleep 30 & echo ok` and blocking in
 * `while true; do sleep 30 & wait; done`, and only the body around it tells
 * the two apart.
 */
const LOOP_BODY_SLEEP = /(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*sleep\s+(\d+(?:\.\d+)?)([smhd]?)?\b/giu;

/** A loop header whose condition is a literal that never changes. */
const UNBOUNDED_LOOP = /^\s*(?:true|:)\s*;?\s*$/iu;

/**
 * `wait` in a loop body: the backgrounded sleeps are joined, so the pass blocks.
 *
 * No `g` flag: it is only ever used through `test()`, and a global regex keeps
 * its `lastIndex` between calls, which made the second loop in a command miss
 * its `wait`.
 */
const LOOP_BODY_WAIT = /(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*wait\b/iu;

/** The iteration count a `for` header states, or 1 when it cannot be read. */
function loopIterations(header) {
    const counted = /\$\(\s*seq\s+1\s+(\d+)\s*\)/iu.exec(header);
    if (counted !== null) return Number(counted[1]);
    const list = /\bin\s+([\s\S]*)$/iu.exec(header);
    if (list === null) return 1;
    // The text is already quote-stripped, so every quoted item is the one
    // placeholder word `quoted` and a plain word count is exact.
    const words = list[1].match(/\S+/gu) ?? [];
    return Math.max(1, words.length);
}

/**
 * Sum of the literal sleeps in one passage, or null when it has none.
 *
 * A sleep the shell backgrounds (`sleep 30 &`) returns at once and is not
 * counted — unless `waits` is set, because a `wait` in the same body joins it
 * and the pass then blocks for the full sleep.
 *
 * @param {string} text - a loop body or header, quote-stripped.
 * @param {boolean} [waits] - whether a backgrounded sleep is waited on.
 * @returns {number | null}
 */
function sleepTotal(text, waits = false) {
    let total = null;
    for (const sleep of text.matchAll(LOOP_BODY_SLEEP)) {
        const amount = toSeconds(`${sleep[1]}${sleep[2] ?? ''}`);
        if (amount === null) continue;
        if (!waits && /^\s*&/u.test(text.slice((sleep.index ?? 0) + sleep[0].length))) continue;
        total = (total ?? 0) + amount;
    }
    return total;
}

/**
 * The reason a loop holds the turn for at least `minSeconds`, if any.
 *
 * The hold is the whole loop, not one pass: `for i in $(seq 1 30); do sleep 10;
 * done` is five minutes of a frozen turn even though no single sleep crosses the
 * threshold. So the per-pass sleep is multiplied by the iteration count before
 * the comparison.
 *
 * The sleep may sit in the condition rather than the body: `while sleep 60; do
 * …; done` checks, then runs, then checks again, and the check itself is the
 * delay. So the header is read when the body has no sleep of its own.
 *
 * A loop with no sleep anywhere is skipped: `for f in *.txt; do wc -l "$f";
 * done` finishes when the glob does, and `while read -r line; do …; done < f`
 * ends at EOF. `while true` has no exit path at all, so it is refused whatever
 * its body does — a `while true; do echo x; done` never returns either.
 *
 * A backgrounded sleep inside a loop body normally costs nothing, but a `wait`
 * in the same body joins it, and the pass then blocks for the full sleep.
 *
 * Only the sleep is counted. Everything else in the body is assumed to cost
 * nothing, which makes the figure a lower bound and keeps the estimate from
 * inventing time it cannot see. A nested loop is matched by the outer one and
 * its body sleeps are summed, which errs toward refusing a genuinely long call.
 *
 * @param {string} text - quote-stripped, heredoc-free command text.
 * @param {number} minSeconds - shortest foreground hold worth refusing.
 * @returns {string | null}
 */
function loopReason(text, minSeconds) {
    // The loop match costs a body rescan per loop head it starts, so a text with
    // thousands of heads and one trailing `done` took 870 ms at 64 KiB. Nothing
    // can match without a `done`, so its absence ends the pass at once; and the
    // scan is confined to the first LOOP_HEAD_BUDGET heads, which bounds the
    // rescans a pathological blob can ask for. Past that bound the text is
    // treated as not a loop, which fails open.
    if (!text.includes('done')) return null;
    let scoped = text;
    let heads = 0;
    for (const head of text.matchAll(LOOP_HEAD)) {
        heads += 1;
        if (heads > LOOP_HEAD_BUDGET) {
            scoped = text.slice(0, head.index);
            break;
        }
    }
    if (scoped === '') return null;
    for (const match of scoped.matchAll(LOOP_SLEEP)) {
        const header = match[1] ?? '';
        const body = match[2] ?? '';
        const unbounded = UNBOUNDED_LOOP.test(header);
        // `sleep 30 &` returns at once — unless the body waits for it.
        const waits = LOOP_BODY_WAIT.test(body);
        let perPass = sleepTotal(body, waits);
        if (perPass === null) perPass = sleepTotal(header);
        if (unbounded) return verdict(KINDS.LOOP, 'a `while true` loop that never returns');
        if (perPass === null) continue;
        const iterations = loopIterations(header);
        const total = perPass * iterations;
        if (total < minSeconds) continue;
        return verdict(KINDS.LOOP, iterations > 1
            ? `a loop holding ${formatSeconds(total)} in the foreground (${iterations} x ${formatSeconds(perPass)})`
            : `a ${formatSeconds(total)} foreground sleep in a loop`);
    }
    return null;
}

/** Loop heads the PowerShell loop pass may scan before the rest is skipped. */
const PS_LOOP_BUDGET = 64;

/** How far past a loop head its `(` and `{` may sit, in characters. */
const PS_HEADER_CHARS = 512;

/**
 * `1..N | ForEach-Object {` and its `%` alias, with or without the array
 * subexpression wrapper `@(1..N)`.
 */
const PS_PIPE_LOOP = /@?\(?\s*(\d+)\s*\.\.\s*(\d+)\s*\)?\s*\|\s*(?:ForEach-Object|%)/giu;

/** `do {` — the condition of a `do { … } while (…)` follows the body. */
const PS_DO_LOOP = /\bdo\s*\{/giu;

/** A script block that runs detached, so a loop inside it does not hold the turn. */
const PS_BACKGROUND = /\bStart-(?:Job|ThreadJob)\b/giu;

/** The body of a brace block, bounded, with the index of its closing brace. */
function braceBody(text, open, limit) {
    let depth = 0;
    const end = Math.min(text.length, open + limit);
    for (let i = open; i < end; i += 1) {
        const char = text[i];
        if (char === '{') depth += 1;
        else if (char === '}') {
            depth -= 1;
            if (depth === 0) return { body: text.slice(open + 1, i), end: i };
        }
    }
    return { body: text.slice(open + 1, end), end };
}

/**
 * The iteration count a PowerShell loop head states, or 1 when it cannot be read.
 *
 * Only literals are read, the same rule the POSIX loop pass follows: a count held
 * in a variable is not evaluated, and one pass is assumed. `for` states its
 * bound as `-lt N` / `-le N` when it counts up, or `-gt N` / `-ge N` when it
 * counts down; `foreach` and a range pipeline state it as `1..N`.
 */
function psIterations(kind, header) {
    if (kind === 'foreach') {
        const range = /(\d+)\s*\.\.\s*(\d+)/u.exec(header);
        return range === null ? 1 : Math.max(Number(range[1]), Number(range[2]));
    }
    if (kind === 'for') {
        // The count is the distance between the counter's literal start and the
        // literal bound: `for ($i = 0; $i -lt 40; …)` runs 40 passes, and
        // `for ($i = 40; $i -gt 0; …)` runs 40 too. Reading only the bound made
        // the descending form look like zero passes.
        const start = /^\s*\$?[\w.]+\s*=\s*(\d+)/u.exec(header);
        const from = start === null ? 0 : Number(start[1]);
        const up = /-l([te])\s+(\d+)/iu.exec(header);
        if (up !== null) return Math.max(1, Number(up[2]) - from + (up[1].toLowerCase() === 'e' ? 1 : 0));
        const down = /-g([te])\s+(\d+)/iu.exec(header);
        if (down !== null) return Math.max(1, from - Number(down[2]) + (down[1].toLowerCase() === 'e' ? 1 : 0));
        const range = /(\d+)\s*\.\.\s*(\d+)/u.exec(header);
        if (range !== null) return Math.max(Number(range[1]), Number(range[2]));
        return 1;
    }
    return 1;
}

/** Whether a loop head is a literal that never changes. */
function psUnbounded(kind, header) {
    const compact = header.replace(/\s+/gu, '');
    if (kind === 'while') return /^(?:\$true|true|1)$/iu.test(compact);
    // `for (;;)` has no condition and no counter: an exit has to come from inside.
    if (kind === 'for') return compact === ';;';
    return false;
}

/** The literal `Start-Sleep` delays one passage asks for, or null when it has none. */
function startSleepTotal(text) {
    let total = null;
    for (const match of text.matchAll(START_SLEEP)) {
        const args = (match[1] ?? '').split(/\s+/u).filter(word => word !== '');
        const seconds = sleepSeconds(args);
        if (seconds === null) continue;
        total = (total ?? 0) + seconds;
    }
    return total;
}

/**
 * The `Start-Job` / `Start-ThreadJob { … }` blocks of a passage.
 *
 * One forward walk over the braces finds every block, so a passage with a
 * thousand heads and few closing braces cannot cost a rescan of the body per
 * head. Heads without a closing brace, and blocks past the head budget, are left
 * out: unbalanced text fails open.
 *
 * @param {string} text
 * @returns {[number, number][]} start (the `Start-Job` word) and end index of
 *   each block, in order.
 */
function detachedSpans(text) {
    const heads = [];
    for (const match of text.matchAll(PS_BACKGROUND)) {
        const brace = text.indexOf('{', match.index + match[0].length);
        if (brace < 0 || brace - match.index > PS_HEADER_CHARS) continue;
        heads.push([match.index, brace]);
        if (heads.length >= PS_LOOP_BUDGET) break;
    }
    if (heads.length === 0) return [];
    const closes = new Map();
    const stack = [];
    for (let i = 0; i < text.length; i += 1) {
        if (text[i] === '{') stack.push(i);
        else if (text[i] === '}' && stack.length > 0) closes.set(stack.pop(), i);
    }
    const spans = [];
    for (const [start, brace] of heads) {
        const end = closes.get(brace);
        if (end !== undefined) spans.push([start, end]);
    }
    return spans;
}

/**
 * A loop body with every `Start-Job { … }` script block blanked out.
 *
 * A `Start-Job` inside the loop is background work: `for (…) { Start-Job {
 * Start-Sleep 8 } }` starts one detached sleeper per pass and returns, so the
 * loop never holds the turn and must not be measured by the sleeps inside that
 * block. Only the sleeps the loop itself waits on are counted; a `Start-Sleep`
 * next to the `Start-Job` still is.
 */
function withoutDetached(text) {
    const spans = detachedSpans(text);
    if (spans.length === 0) return text;
    let out = '';
    let last = 0;
    for (const [start, end] of spans) {
        if (start < last) continue;
        out += text.slice(last, start) + ' ';
        last = Math.min(text.length, end + 1);
    }
    return out + text.slice(last);
}

/**
 * The reason a PowerShell loop holds the turn for at least `minSeconds`, if any.
 *
 * The POSIX pass only reads `for … do … done`, so the brace form agents actually
 * write — `for ($i=0; $i -lt 40; $i++) { Start-Sleep -Seconds 8; … }` — was
 * invisible: one pass is eight seconds, under the threshold, and the loop was
 * allowed to run for 327 seconds. The sleeps are summed over the body and
 * multiplied by the iteration count, then compared, exactly like the POSIX pass.
 *
 * Shapes read: `for (…) { }`, `while (…) { }`, `foreach (…) { }`,
 * `do { } while (…)`, and `1..N | ForEach-Object { }` (or its `%` alias).
 *
 * A loop inside `Start-Job { … }` runs detached, so it does not hold the turn
 * and is skipped — otherwise the ordinary "start a poller and end the turn"
 * shape would be refused. The reverse is detached too: a `Start-Job` inside the
 * loop body starts a job and returns, so the sleeps inside that block belong to
 * the job and are dropped before the sum.
 *
 * Scanning is bounded: at most {@link PS_LOOP_BUDGET} heads, each header and
 * body cut at a fixed width, and every body read by a single forward pass.
 *
 * @param {string} text - quote-stripped, comment-free command text.
 * @param {number} minSeconds - shortest foreground hold worth refusing.
 * @returns {{ kind: string, reason: string } | null}
 */
function powerShellLoopReason(text, minSeconds) {
    if (!text.includes('{') || !text.includes('}')) return null;
    // Ranges of `Start-Job { … }` bodies; a head inside one is background work.
    const detached = detachedSpans(text);
    const isDetached = (index) => detached.some(([start, end]) => index >= start && index <= end);

    const judge = (kind, header, body, trailing, index, passes) => {
        if (isDetached(index)) return null;
        if (psUnbounded(kind, header) || (trailing !== undefined && psUnbounded('while', trailing))) {
            return verdict(KINDS.LOOP, 'a PowerShell loop with no exit path that never returns');
        }
        const perPass = startSleepTotal(withoutDetached(body));
        if (perPass === null) return null;
        const iterations = passes ?? psIterations(kind, header);
        const total = perPass * iterations;
        if (total < minSeconds) return null;
        return verdict(KINDS.LOOP, iterations > 1
            ? `a PowerShell loop holding ${formatSeconds(total)} in the foreground (${iterations} x ${formatSeconds(perPass)})`
            : `a ${formatSeconds(total)} foreground Start-Sleep in a PowerShell loop`);
    };

    let budget = PS_LOOP_BUDGET;
    for (const match of text.matchAll(/\b(for|while|foreach)\s*\(/giu)) {
        if (budget <= 0) break;
        budget -= 1;
        const kind = match[1].toLowerCase();
        const open = match.index + match[0].length - 1;
        const close = text.indexOf(')', open + 1);
        if (close < 0 || close - open > PS_HEADER_CHARS) continue;
        const brace = text.indexOf('{', close + 1);
        if (brace < 0 || brace - close > PS_HEADER_CHARS) continue;
        const found = judge(kind, text.slice(open + 1, close), braceBody(text, brace, LOOP_BODY_CHARS).body, undefined, match.index);
        if (found !== null) return found;
    }
    for (const match of text.matchAll(PS_PIPE_LOOP)) {
        if (budget <= 0) break;
        budget -= 1;
        const brace = text.indexOf('{', match.index + match[0].length);
        if (brace < 0 || brace - match.index > PS_HEADER_CHARS) continue;
        const found = judge('foreach', `${match[1]}..${match[2]}`, braceBody(text, brace, LOOP_BODY_CHARS).body, undefined, match.index);
        if (found !== null) return found;
    }
    for (const match of text.matchAll(PS_DO_LOOP)) {
        if (budget <= 0) break;
        budget -= 1;
        const open = match.index + match[0].length - 1;
        const { body, end } = braceBody(text, open, LOOP_BODY_CHARS);
        const after = /^\s*while\s*\(([^)]{0,512})\)/iu.exec(text.slice(end + 1));
        // The condition of a `do … while (…)` is where its count is written, so
        // it is read the same way a `for` bound is.
        const condition = after === null ? '' : after[1];
        const found = judge('do', condition, body, after === null ? undefined : condition, match.index, psIterations('for', condition));
        if (found !== null) return found;
    }
    return null;
}
