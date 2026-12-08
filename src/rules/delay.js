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
    unboundedProcessWait,
    WAIT_FOR_EXIT,
    devServerReason,
    START_SLEEP,
    loopReason,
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
 * Whether a `ping` invocation carries a packet count.
 *
 * Windows spells the count `-n 4`; MSYS/Linux spells it `-c 4`. A bare `-n`
 * with no number after it is the Linux "numeric output" flag, which does not
 * bound the run, so the value has to be checked rather than the flag alone.
 *
 * @param {string[]} args
 * @returns {boolean}
 */
function pingHasCount(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (PING_COUNT_FLAGS.has(arg) && /^\d+$/u.test(args[i + 1] ?? '')) return true;
        if (/^-[cn]\d+$/u.test(arg)) return true;
        if (arg.startsWith('--count=') && /^\d+$/u.test(arg.slice('--count='.length))) return true;
    }
    return false;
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
    if (pingHasCount(args)) return true;
    return platform === 'win32' && !args.includes('-t');
}

/**
 * Whether a process-waiting command holds the turn with no stated ceiling.
 *
 * `Start-Process -Wait`, `Wait-Process` and `Wait-Job` hold the turn exactly
 * like a `sleep`, but with no duration in the text: a hung process waits
 * forever. The family was invisible to an earlier version, which read
 * `Start-Process` as an ordinary word — the reported shape was a build
 * followed by a `-Wait` run whose output is collected at the end.
 *
 * A bounded form is allowed: `-Timeout 60` ends on its own, and so does
 * `Start-Process` without `-Wait`. `$p.WaitForExit()` is judged separately by
 * the caller, because it is a method call, not a command word.
 *
 * @param {string} word - lower-cased command word.
 * @param {string[]} args - the arguments after the command word.
 * @returns {boolean} whether the invocation waits without a ceiling.
 */
function unboundedProcessWait(word, args) {
    // `-Wait` alone waits; `-Wait:$false` / `-Wait:0` does not, and `-Wait:$true`
    // does. Reading the joined value keeps the two apart.
    const hasFlag = (name) => args.some((arg) => {
        const match = new RegExp(`^-${name}(?::(\\S+))?$`, 'iu').exec(arg);
        if (match === null) return false;
        const value = match[1];
        return value === undefined || !/^(?:\$false|0|false)$/iu.test(value);
    });
    const hasTimeout = () => {
        for (let i = 0; i < args.length; i += 1) {
            if (/^-Timeout(?::(\d+))?$/iu.test(args[i])) return true;
            if (/^-Timeout$/iu.test(args[i]) && /^\d+(?:\.\d+)?$/u.test(args[i + 1] ?? '')) return true;
        }
        return false;
    };

    if (word === 'start-process') {
        // `-NoNewWindow -Wait -PassThru` is the shape agents write to run a
        // program and read its exit code; without `-Wait` it returns at once.
        return hasFlag('Wait') && !hasTimeout();
    }
    if (word === 'wait-process' || word === 'wait-job') {
        // `-Timeout` bounds the wait; without it the cmdlet waits forever.
        return !hasTimeout();
    }
    return false;
}

/** An unbounded `.WaitForExit()` in a segment, as a regex over prepared text. */
const WAIT_FOR_EXIT = /\.\s*WaitForExit\s*\(\s*\)/iu;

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
