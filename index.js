/**
 * dsh-sleep-guard — refuse calls that would block a whole foreground turn.
 *
 * A foreground blocking command returns only after a long delay (or never), and
 * the agent can do nothing meanwhile. Work that outlives its step belongs in
 * `run_in_background` + `job_output({wait: true})`, which returns immediately and
 * lets the job be collected later.
 *
 * The row registers a monotonic `ctx.tools.guard()`: the decision is synchronous,
 * cannot be re-granted by a later listener, and has no waterfall to hand back to.
 * It is hygiene, not a security boundary: a guard bug must never block an
 * unrelated command, so every path below fails open. Destructive command analysis
 * stays with cc-safety-net, which parses shell structure far more thoroughly
 * than this file tries to.
 *
 * Two kinds of call hold a turn: a foreground command that returns late or never,
 * and a blocking wait (`job_output` with `wait: true`, `wait_agent`) whose ceiling
 * is longer than one step should last. Both are judged here.
 */

//
// The detectors live under `src/` by layer: text preprocessing, command-word
// parsing, and the three rule groups. This file owns the row: settings, the
// prompt section, refusal wording and logging, and the guard that ties them.

import { MAX_SCAN_CHARS, dropHereStrings, dropHeredocs, stripQuoted, dropRedirections, dropComments, segments } from './src/text.js';
import { commandOf, hasArg } from './src/parse.js';
import { formatSeconds } from './src/format.js';
import { FOLLOW, SHORT_CIRCUIT, KINDS, verdict } from './src/rules/shared.js';
import { sleepSeconds, pingBounded, pingCountSeconds, processWaitReason, waitForExitReason, timeoutSeconds, transferSeconds, devServerReason, START_SLEEP, loopReason, powerShellLoopReason, detachedSpans } from './src/rules/delay.js';
import { interactiveReason } from './src/rules/interactive.js';
import { waitReason } from './src/rules/wait.js';

export const name = 'dsh-sleep-guard';

/** The tools service must exist before this row can register its guard. */
export const inject = ['tools'];

/**
 * Tools whose `command` argument is a shell command line.
 *
 * `bash` and `pwsh` cover both the regular and the persistent variants: the
 * persistent tools register under the same names and take only `{ command }`,
 * with no `run_in_background`, so they are the ones most in need of a guard.
 * `pwsh_persistent`, `shell` and `ops_bash` are not registered by any shipped
 * package on this profile; they are kept for profiles that install a matching
 * tool (dsh-ops provides `ops_bash`) and never match otherwise.
 */
const SHELL_TOOLS = new Set(['ops_bash', 'bash', 'pwsh', 'pwsh_persistent', 'shell']);

/** Shortest foreground delay worth refusing, in seconds. */
const MIN_SECONDS = 20;

/** Longest single blocking wait worth allowing, in milliseconds. */
const MAX_WAIT_MS = 300000;

/** Most refusal lines one mounted guard may write, across its whole lifetime. */
const LOG_LIMIT = 100;

/** Shortest gap between two refusal lines, so a burst collapses into one. */
const LOG_GAP_MS = 1000;

/**
 * How many times the same command may repeat inside {@link POLL_WINDOW_MS}.
 *
 * Polling is the substitute for sleeping: run the same check, look, run it again.
 * It costs a full round trip each time and is what the guard's own advice — "lift
 * the check out of the loop" — is trying to prevent.
 *
 * Eight, not five, after measuring the alternative against real sessions. Across
 * 4,832 shell calls, five would have refused a `dotnet build` run while the agent
 * was iterating on compile errors — the same command, several times inside two
 * minutes, which is legitimate work, not polling. A build that fails, gets fixed
 * and is rebuilt is exactly what a tight threshold punishes.
 *
 * At eight almost nothing real trips: the archive's genuine polls — a status
 * script run seven times in 82 s, a file read five times in 100 s — sit *below*
 * it, so this rule mainly fires on a machine-generated loop rather than catching
 * the cases that motivated it. That is the honest trade: a false refusal costs an
 * agent its build, a missed one costs the round trips it was already spending.
 * `pollRepeat: 5` restores the tight setting for anyone who wants it.
 */
const POLL_REPEAT_LIMIT = 8;

/** Window over which repeats are counted. */
const POLL_WINDOW_MS = 120000;

/** Most distinct commands the repeat table tracks before it is cleared. */
const POLL_MAX_TRACKED = 256;

/**
 * Longest normalised command the repeat table will key on, in characters.
 *
 * The table is bounded by entry count, so without this a caller could retain
 * 256 keys of 64 KiB. A poll is a short check, so a longer key is not one.
 */
const POLL_MAX_KEY_CHARS = 4096;

/**
 * Counts how often each command has run recently, so a poll can be told from a
 * retry.
 *
 * This is the only state the guard keeps, and it is deliberately small and
 * bounded: a Map of normalised command to the timestamps of its recent runs, with
 * expired entries dropped on each pass and the whole table cleared if it ever
 * grows past {@link POLL_MAX_TRACKED}. Losing that state costs a missed refusal,
 * never a wrong one, which is the direction a guard should fail.
 *
 * The command is keyed after whitespace normalisation only. Normalising further —
 * dropping paths or arguments — would merge commands that differ in what they
 * check, and refusing one because another repeated is a false positive.
 *
 * @param {number} limit - how many repeats are allowed inside the window.
 * @param {number} windowMs - the window.
 * @returns {(command: string, now: number) => number} records a run and returns
 *   how many times that command has now run inside the window, or 0 when the
 *   command is not countable (empty, or too long to be a check).
 */
function createPollCounter(limit, windowMs) {
    const runs = new Map();
    return (command, now) => {
        if (typeof command !== 'string') return 0;
        const key = command.replace(/\s+/gu, ' ').trim();
        // A check is a short command. Capping the key at POLL_MAX_KEY_CHARS keeps
        // the table bounded by bytes rather than by entries alone: 256 keys of
        // 64 KiB was about 23 MB of retained text, and a generated blob that
        // long is not a poll worth counting.
        if (key === '' || key.length > POLL_MAX_KEY_CHARS) return 0;
        let times = runs.get(key);
        if (times === undefined) {
            if (runs.size >= POLL_MAX_TRACKED) runs.clear();
            times = [];
            runs.set(key, times);
        }
        // Drop anything older than the window before counting, so the array cannot
        // grow without bound on a command that runs many times a day.
        const fresh = times.filter(t => now - t <= windowMs);
        fresh.push(now);
        runs.set(key, fresh);
        return fresh.length;
    };
}

/** A segment whose whole command is a bare `wait`, joining backgrounded work. */
const BARE_WAIT = /^\s*wait\s*$/iu;

/**
 * Longest prompt section this plugin will inject, in characters.
 *
 * A prompt section is paid on every request of every session, so it is the most
 * expensive text the plugin writes. Enforcement lives in the denial message,
 * which is paid only when a refusal actually happens; the section only has to
 * say what the model should do *before* acting. This bound keeps a future edit
 * from turning it into a manual — the same failure another guard plugin hit when
 * its section grew to 3012 characters, about seven times the largest official
 * tool section.
 */
export const PROMPT_MAX_CHARS = 420;

/**
 * The rule the model sees before it acts.
 *
 * Prevention, not enforcement: the guard already refuses, but every refusal
 * costs a round trip. Saying the rule up front keeps that rare. It names the
 * shapes and the alternative, and stops — the reasoning belongs in the refusal,
 * not in a section paid on every request.
 */
const PROMPT_TEXT = [
    'Do not wait in the foreground: `sleep N`, `tail -f`, `watch`, unbounded `ping`,',
    'dev servers and polling loops freeze the step until they end. Start long work',
    'with `run_in_background: true` and collect it with `job_output`, or end the turn',
    'and let the completion notice wake you. Do not start interactive commands',
    '(`sudo` without `-n`, `ssh` without `BatchMode`, editors, REPLs, `-it`) — nothing',
    'can answer their prompt.',
].join(' ');

/**
 * Refusal number at which the message stops assuming a one-off mistake.
 *
 * Three is the point where "I typed a long sleep" has usually become "I want to
 * wait and I keep restating it". The message changes once, at that count, and
 * never escalates again: a running count in every line would be noise, and a
 * further escalation would only repeat what the first one said.
 */
const REPEAT_AT = 3;

/**
 * Read the `config` a patch row carries.
 *
 * The package keeps its knobs dependency-free: there is no `Config` schema, so
 * cordis hands the patch layer's object to `apply` untouched. Each key falls
 * back to its shipped default when it is missing or malformed, because a typo
 * in a patch must not silently disable the guard.
 *
 * @param {unknown} config - the raw `config` of the patch row, if any.
 * @returns {{ shellTools: Set<string>, minSeconds: number, maxWaitMs: number }} the active settings.
 */
function resolveSettings(config) {
    const raw = config !== null && typeof config === 'object' ? config : {};
    const minSeconds = typeof raw.minSeconds === 'number'
        && Number.isFinite(raw.minSeconds) && raw.minSeconds > 0
        ? raw.minSeconds
        : MIN_SECONDS;
    const maxWaitMs = typeof raw.maxWaitMs === 'number'
        && Number.isFinite(raw.maxWaitMs) && raw.maxWaitMs > 0
        ? raw.maxWaitMs
        : MAX_WAIT_MS;
    // 0 turns polling detection off, which is the one value that must survive the
    // "malformed falls back to the default" rule.
    const pollRepeat = typeof raw.pollRepeat === 'number'
        && Number.isFinite(raw.pollRepeat) && raw.pollRepeat >= 0
        ? Math.floor(raw.pollRepeat)
        : POLL_REPEAT_LIMIT;
    const pollWindowMs = typeof raw.pollWindowMs === 'number'
        && Number.isFinite(raw.pollWindowMs) && raw.pollWindowMs > 0
        ? raw.pollWindowMs
        : POLL_WINDOW_MS;
    const listed = Array.isArray(raw.shellTools)
        ? raw.shellTools.filter(tool => typeof tool === 'string' && tool !== '')
        : [];
    // Tools whose `command` is a path to a script file, so the command text is
    // not what runs. Empty by default: no shipped shell tool declares
    // `script_path`, and the host accepts undeclared arguments, so trusting the
    // property alone let any caller switch the guard off for one call.
    const scriptListed = Array.isArray(raw.scriptPathTools)
        ? raw.scriptPathTools.filter(tool => typeof tool === 'string' && tool !== '')
        : [];
    return {
        shellTools: listed.length > 0 ? new Set(listed) : SHELL_TOOLS,
        scriptPathTools: new Set(scriptListed),
        minSeconds,
        maxWaitMs,
        pollRepeat,
        pollWindowMs,
    };
}

/**
 * Prefix on every reason `findInteractive` returns.
 *
 * The two classes need different handling — a delay is excused by
 * `run_in_background`, an interactive command is not — so the caller has to be
 * able to tell them apart without re-parsing prose. The prefix is a marker, not
 * part of the sentence shown to the model.
 */
export const INTERACTIVE_PREFIX = 'interactive: ';

/** A `[Console]::ReadLine()` / `ReadKey()` call: it waits for typed input. */
const CONSOLE_READ = /\[\s*(?:System\.)?Console\s*\]\s*::\s*Read(?:Line|Key)\s*\(/iu;

/**
 * Remove {@link INTERACTIVE_PREFIX} from the front of a reason.
 *
 * Only the front: the prefix is a marker this plugin writes, so a reason that
 * merely mentions the same text later must keep it.
 *
 * @param {string} reason
 * @returns {string}
 */
function stripInteractivePrefix(reason) {
    return reason.startsWith(INTERACTIVE_PREFIX) ? reason.slice(INTERACTIVE_PREFIX.length) : reason;
}

/**
 * The text every detector reads: the head of the command with here-string and
 * heredoc bodies, quoted passages and descriptor redirections removed.
 *
 * Both finders run the same chain, and it is the most expensive part of a
 * call, so it is done once and shared by the guard. An oversized command is
 * cut at {@link MAX_SCAN_CHARS}: the tail is not analyzed, which fails open
 * rather than guessing.
 *
 * @param {unknown} command - the raw `command` argument.
 * @returns {string | null} the prepared text, or null when there is nothing to read.
 */
function prepare(command) {
    if (typeof command !== 'string' || command === '') return null;
    const scoped = command.length > MAX_SCAN_CHARS ? command.slice(0, MAX_SCAN_CHARS) : command;
    // Comments go before every pass, not just the loop match: a commented-out
    // `Start-Sleep 300` or `.WaitForExit()` used to be read as a real call and
    // refuse an ordinary command.
    return dropComments(stripQuoted(dropRedirections(dropHeredocs(dropHereStrings(scoped)))));
}

/**
 * Most interpreter layers read: the outer command, the string it runs, and the
 * string that one runs. Deeper nesting is generated text, not a command.
 */
const MAX_NEST_DEPTH = 2;

/** Total characters of nested command text analyzed per top-level call. */
const MAX_NEST_CHARS = 65536;

/**
 * An interpreter invocation whose command argument is another command line.
 *
 * `pwsh -Command "Start-Sleep -Seconds 300"` reaches the guard as one command
 * whose quoted argument is removed before the rules read it, so the delay was
 * invisible; `node -e` appeared 207 times in the sessions this guard was tuned
 * against. Only known interpreters are followed, so `echo "sleep 300"` is still
 * an echo of nine characters.
 *
 * The argument is taken from the rest of the line only after a word passes the
 * comment/quote checks, and only up to {@link MAX_ARG_CHARS}: capturing the rest
 * of the line inside the match itself copied it once per candidate word, which
 * turned a 64 KiB line with thousands of candidates into a quadratic scan.
 */
const INTERPRETER_CALL = /\b(pwsh|powershell|cmd|bash|sh|node|python3?|py|iex|invoke-expression|eval)(?:\.(?:exe|cmd|bat|ps1))?["']?(?=\s)/giu;

/** Longest argument text read from one interpreter call. */
const MAX_ARG_CHARS = 8192;

/** The character that may precede an interpreter word. */
const INTERPRETER_LEAD = /[\s;&|()"'`\\/]/u;

/**
 * Quoted passages and comments of a raw command, found in one pass.
 *
 * The interpreter pass reads the raw command — quotes and all — because the text
 * it wants is exactly the text `prepare()` removes. That means it also has to
 * know where a quote opens and where a comment starts, the same way `stripQuoted`
 * and `dropComments` do: a quote opens only when a matching one follows, and `#`
 * opens a comment only at the start of a word. Otherwise `# bash -c "sleep 300"`
 * or `echo hi # pwsh -Command "Start-Sleep 300"` would be read as a real call,
 * and the commit message `git commit -m "bash -c 'sleep 300'"` as one too.
 *
 * @param {string} command
 * @returns {{ quoted: [number, number][], comments: [number, number][] }} start
 *   and end index of each quoted passage and each comment, in order.
 */
function scanStructure(command) {
    const quoted = [];
    const comments = [];
    let i = 0;
    while (i < command.length) {
        const char = command[i];
        if (char === '"' || char === "'") {
            const closing = command.indexOf(char, i + 1);
            if (closing < 0) {
                i += 1;
                continue;
            }
            quoted.push([i, closing]);
            i = closing + 1;
            continue;
        }
        if (char === '<' && command[i + 1] === '#') {
            const end = command.indexOf('#>', i + 2);
            if (end < 0) {
                i += 1;
                continue;
            }
            comments.push([i, end + 1]);
            i = end + 2;
            continue;
        }
        // `#` opens a comment only at the start of a word; `a#b` stays literal.
        if (char === '#' && (i === 0 || /[\s;&|({]/u.test(command[i - 1]))) {
            const eol = command.indexOf('\n', i);
            const end = eol < 0 ? command.length - 1 : eol - 1;
            comments.push([i, end]);
            i = end + 1;
            continue;
        }
        i += 1;
    }
    return { quoted, comments };
}

/**
 * A lookup over ordered ranges that assumes its caller scans forward.
 *
 * The interpreter scan only moves right, so a cursor is enough; testing every
 * range per match was quadratic, and a 420 KB command took 2.5 s on the
 * synchronous pre-execute path.
 *
 * @param {[number, number][]} ranges
 * @returns {(index: number) => [number, number] | null} the range containing the
 *   index, or null.
 */
function rangeCursor(ranges) {
    let cursor = 0;
    return (index) => {
        while (cursor < ranges.length && ranges[cursor][1] < index) cursor += 1;
        const range = ranges[cursor];
        return range !== undefined && index > range[0] && index <= range[1] ? range : null;
    };
}

/**
 * Whether a quoted passage is just the path of an interpreter.
 *
 * Windows needs the quotes when the path has a space in it —
 * `"C:\Program Files\PowerShell\7\pwsh.exe" -Command …` — so a quoted passage
 * that is a whole word ending in an executable suffix is still read as the
 * interpreter it names. Any other quoted passage is text: a commit message that
 * quotes `bash -c 'sleep 300'` is not a call.
 *
 * @param {string} command - the raw command.
 * @param {[number, number]} range - the quoted passage.
 * @returns {boolean}
 */
function isExecutablePath(command, [start, end]) {
    const before = start === 0 ? '' : command[start - 1];
    if (before !== '' && !/[\s;&|(]/u.test(before)) return false;
    const after = end + 1 >= command.length ? '' : command[end + 1];
    if (after !== '' && !/[\s;&|)]/u.test(after)) return false;
    return /(?:^|[\\/])[^\\/'"`\n]+\.(?:exe|cmd|bat|ps1)$/iu.test(command.slice(start + 1, end));
}

/**
 * The argument a `-c`-style flag passes, read as a quoted string or as words.
 *
 * @param {string} text - the text after the flag.
 * @param {'next' | 'rest'} mode - whether the flag takes one word or the rest.
 * @returns {string | null}
 */
function interpreterArgument(text, mode) {
    const rest = text.replace(/^\s+/u, '');
    if (rest === '') return null;
    const quote = rest[0];
    if (quote === '"' || quote === "'") {
        let out = '';
        let i = 1;
        while (i < rest.length) {
            const char = rest[i];
            if (char === '\\' && quote === '"') {
                out += rest[i + 1] ?? '';
                i += 2;
                continue;
            }
            if (char === quote) {
                // PowerShell escapes a quote inside a single-quoted string by
                // doubling it.
                if (quote === "'" && rest[i + 1] === "'") {
                    out += "'";
                    i += 2;
                    continue;
                }
                return out;
            }
            out += char;
            i += 1;
        }
        return out;
    }
    if (mode === 'rest') return rest;
    const word = /^[^\s]+/u.exec(rest);
    return word === null ? null : word[0];
}

/**
 * Every command line an interpreter is asked to run inside `command`.
 *
 * The command is cut at {@link MAX_SCAN_CHARS} first, the same bound every other
 * rule reads under: the interpreter pass runs on the raw text, so without the
 * cut a megabyte command would be scanned synchronously on `pre-execute`.
 *
 * @param {string} command - the raw command.
 * @returns {{ inner: string, program: string | null }[]} the inner text, and the
 *   language when the interpreter runs a program rather than a command line.
 */
function interpreterBodies(command) {
    if (typeof command !== 'string' || command === '') return [];
    const scoped = command.length > MAX_SCAN_CHARS ? command.slice(0, MAX_SCAN_CHARS) : command;
    // Heredoc and here-string bodies are file contents, not commands — the same
    // call `prepare()` makes. Without this, writing a script that contains
    // `bash -c "sleep 300"` was refused as a five-minute sleep.
    const masked = dropHeredocs(dropHereStrings(scoped));
    const { quoted, comments } = scanStructure(masked);
    const quotedAt = rangeCursor(quoted);
    const commentAt = rangeCursor(comments);
    // A `Start-Job { … }` body runs detached, so a command inside it does not
    // hold the turn — the same policy the loop pass follows. Without this,
    // `Start-Job { iex 'Start-Sleep 300' }` was refused while the identical
    // `Start-Job { Start-Sleep 300 }` was allowed. A `Start-Job` inside a quote
    // or a comment is text, not a job, and must not open a span: separate
    // cursors are used so the main scan's cursors stay untouched.
    const detachedQuotedAt = rangeCursor(quoted);
    const detachedCommentAt = rangeCursor(comments);
    const detachedSpansOf = () => {
        if (!/\bStart-(?:Job|ThreadJob)\b/u.test(masked)) return [];
        return detachedSpans(masked)
            .filter(([start]) => detachedQuotedAt(start) === null && detachedCommentAt(start) === null)
            // The detached body is the brace block, not the whole call: an
            // argument evaluated before the brace (`-ArgumentList (bash -c …)`)
            // still runs in the foreground.
            .map(([start, end]) => [masked.indexOf('{', start), end])
            .filter(([brace, end]) => brace >= 0 && brace <= end);
    };
    const detached = detachedSpansOf();
    const inDetached = (index) => detached.some(([start, end]) => index >= start && index <= end);
    const out = [];
    const pattern = new RegExp(INTERPRETER_CALL.source, INTERPRETER_CALL.flags);
    // The verdict for one quoted passage is cached: every word inside it asks the
    // same question, and re-slicing a 64 KiB passage per word was quadratic.
    let checkedQuote = null;
    let quoteAllows = false;
    // Total argument text one passage may add up: a line full of real calls must
    // not each copy its own 8 KiB.
    let argBudget = MAX_NEST_CHARS;
    // `iex` / `eval` only count at the start of a segment; one forward pointer
    // keeps that test linear instead of scanning back per candidate word.
    let segHasWord = false;
    let sepScan = 0;
    const atSegmentStart = (index) => {
        while (sepScan < index) {
            const char = masked[sepScan];
            if (char === ';' || char === '|' || char === '&' || char === '\n' || char === '{' || char === '(') {
                segHasWord = false;
            } else if (!/\s/u.test(char)) {
                segHasWord = true;
            }
            sepScan += 1;
        }
        return !segHasWord;
    };
    let match;
    while ((match = pattern.exec(masked)) !== null) {
        // Restart just past the interpreter word, so the rest of the line is
        // still searched for another call; the argument text is read below.
        pattern.lastIndex = match.index + match[1].length;
        if (commentAt(match.index) !== null) continue;
        const quote = quotedAt(match.index);
        if (quote !== null) {
            if (quote !== checkedQuote) {
                checkedQuote = quote;
                quoteAllows = isExecutablePath(masked, quote);
            }
            if (!quoteAllows) continue;
        }
        const lead = match.index === 0 ? '' : masked[match.index - 1];
        if (lead !== '' && !INTERPRETER_LEAD.test(lead)) continue;
        if (inDetached(match.index)) continue;
        let cursor = match.index + match[0].length;
        while (cursor < masked.length && /\s/u.test(masked[cursor])) cursor += 1;
        const name = match[1].toLowerCase();
        // `iex` / `Invoke-Expression` / bash `eval` take the command as a
        // positional argument instead of behind a flag. Only a segment head
        // counts: `echo eval 'sleep 300'` prints the word, it does not run it.
        if (name === 'iex' || name === 'invoke-expression' || name === 'eval') {
            if (!atSegmentStart(match.index)) continue;
            if (argBudget <= 0) break;
            const text = masked.slice(cursor, cursor + MAX_ARG_CHARS);
            argBudget -= text.length;
            // bash's `eval -- 'cmd'` ends its own options before the command.
            const inner = interpreterArgument(text.replace(/^--\s+/u, ''), 'rest');
            if (inner !== null) out.push({ inner, program: null });
            continue;
        }
        // Every other interpreter takes its command from a flag, and the flag
        // comes first: `-c`, `-e`, `-Command`, `/c`. A word followed by
        // something else is an argument or a name, and reading its line would
        // only copy text that cannot be a call.
        if (masked[cursor] !== '-' && masked[cursor] !== '/') continue;
        if (argBudget <= 0) break;
        // A newline inside a quoted argument does not end the argument: a
        // multi-line `node -e "…"` program continues until the quote closes.
        let lineEnd = masked.indexOf('\n', cursor);
        if (lineEnd < 0) lineEnd = masked.length;
        for (let guard = 0; guard < 8 && lineEnd < masked.length; guard += 1) {
            const span = quotedAt(lineEnd);
            if (span === null) break;
            const next = masked.indexOf('\n', span[1] + 1);
            if (next < 0) { lineEnd = masked.length; break; }
            lineEnd = next;
        }
        const args = masked.slice(cursor, Math.min(lineEnd, cursor + MAX_ARG_CHARS));
        argBudget -= args.length;
        if (name === 'pwsh' || name === 'powershell') {
            const flag = /(?:^|\s)-(?:command|c)(?=\s|$)/iu.exec(args);
            if (flag === null) continue;
            const inner = interpreterArgument(args.slice(flag.index + flag[0].length), 'rest');
            if (inner !== null) out.push({ inner, program: null });
            continue;
        }
        if (name === 'cmd') {
            const flag = /(?:^|\s)(?:\/c|\/\/c)(?=\s|$)/iu.exec(args);
            if (flag === null) continue;
            const inner = interpreterArgument(args.slice(flag.index + flag[0].length), 'rest');
            if (inner !== null) out.push({ inner, program: null });
            continue;
        }
        if (name === 'bash' || name === 'sh') {
            const flag = /(?:^|\s)-[a-z]*c(?=\s|$)/iu.exec(args);
            if (flag === null) continue;
            const inner = interpreterArgument(args.slice(flag.index + flag[0].length), 'next');
            if (inner !== null) out.push({ inner, program: null });
            continue;
        }
        if (name === 'node') {
            const flag = /(?:^|\s)(?:-e|--eval)(?:=|\s|$)/iu.exec(args);
            if (flag === null) continue;
            const inner = interpreterArgument(args.slice(flag.index + flag[0].length), 'next');
            if (inner !== null) out.push({ inner, program: 'js' });
            continue;
        }
        // python / python3 / py
        const flag = /(?:^|\s)-c(?=\s|$)/iu.exec(args);
        if (flag === null) continue;
        const inner = interpreterArgument(args.slice(flag.index + flag[0].length), 'next');
        if (inner !== null) out.push({ inner, program: 'python' });
    }
    return out;
}

/**
 * The reason a program passed to `node -e` / `python -c` sleeps on purpose.
 *
 * The shell rules look for command words, and a program has none. Only literal
 * delays are read: a `setTimeout` with a fixed millisecond argument, a
 * `time.sleep(seconds)`, and the two infinite-loop idioms. Everything else is
 * left alone, which is the same fail-open direction every other rule takes.
 */
function programReason(text, program, minSeconds) {
    if (program === 'js') {
        for (const match of text.matchAll(/setTimeout\s*\([\s\S]{0,120}?,\s*(\d+)\s*\)/giu)) {
            const seconds = Number(match[1]) / 1000;
            if (seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} setTimeout in a node -e program`);
        }
        if (/\bwhile\s*\(\s*(?:true|1)\s*\)/iu.test(text)) return verdict(KINDS.LOOP, 'a `while (true)` loop in a node program that never returns');
        return null;
    }
    if (program === 'python') {
        for (const match of text.matchAll(/time\.sleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)/giu)) {
            const seconds = Number(match[1]);
            if (seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} time.sleep in a python program`);
        }
        if (/\bwhile\s+True\s*:/iu.test(text)) return verdict(KINDS.LOOP, 'a `while True:` loop in a python program that never returns');
        return null;
    }
    return null;
}

/** Findings for one command and every command nested inside it. */
function analyzeDeep(command, minSeconds, platform) {
    const state = {
        minSeconds,
        platform,
        depth: 0,
        budget: MAX_NEST_CHARS,
        interactive: null,
        blocking: null,
    };
    analyzeText(command, state);
    return state;
}

/** Reads one layer, then the command lines it runs through an interpreter. */
function analyzeText(command, state) {
    const text = prepare(command);
    if (text !== null) {
        if (state.interactive === null) state.interactive = interactiveIn(text);
        if (state.blocking === null) state.blocking = blockingIn(text, state.minSeconds, state.platform);
    }
    if (state.depth >= MAX_NEST_DEPTH) return;
    // The interpreter pass reads the raw text, so it gets the same cut `prepare`
    // applies; otherwise a megabyte command would be scanned in full here.
    const raw = typeof command === 'string' && command.length > MAX_SCAN_CHARS ? command.slice(0, MAX_SCAN_CHARS) : command;
    for (const { inner, program } of interpreterBodies(raw)) {
        if (state.budget <= 0) return;
        state.budget -= inner.length;
        if (state.blocking === null && program !== null) {
            const prepared = prepare(inner);
            state.blocking = prepared === null ? null : programReason(prepared, program, state.minSeconds);
        }
        state.depth += 1;
        analyzeText(inner, state);
        state.depth -= 1;
        if (state.blocking !== null && state.interactive !== null) return;
    }
}

/**
 * Find the reason a command waits for a person, if any.
 *
 * Split from `findBlocking` because the two classes are exempted differently:
 * `run_in_background` excuses a delay, but not an interactive command — a
 * background job has no stdin, so the prompt hangs invisibly and the agent waits
 * for a completion notice that cannot arrive.
 *
 * The returned reason carries {@link INTERACTIVE_PREFIX} so `findBlocking` and
 * the guard can tell it apart from a delay.
 *
 * @param {string} command - the raw shell command.
 * @returns {string | null} a prefixed reason, or null when nothing prompts.
 */
export function findInteractive(command) {
    const found = analyzeDeep(command, MIN_SECONDS, process.platform).interactive;
    return found === null ? null : found.reason;
}

/** {@link findInteractive} on already-prepared text, as a verdict. */
function interactiveIn(text) {
    // `[Console]::ReadLine()` is a method call, not a command word, so no segment
    // sees it; it waits for typed input exactly like `Read-Host`.
    if (CONSOLE_READ.test(text)) {
        return verdict(KINDS.INTERACTIVE, `${INTERACTIVE_PREFIX}a [Console] read that waits for typed input`);
    }
    for (const { text: body } of segments(text)) {
        const reason = interactiveReason(body);
        if (reason !== null) return verdict(KINDS.INTERACTIVE, `${INTERACTIVE_PREFIX}${reason}`);
    }
    return null;
}

/**
 * Find the reason a command would block the turn, if any.
 *
 * @param {string} command - the raw shell command.
 * @param {number} [minSeconds] - shortest foreground delay to refuse.
 * @param {string} [platform] - `process.platform` of the running host; the
 *   `ping` bound differs between Windows and MSYS/Linux.
 * @returns {string | null} a human-readable reason, or null when nothing blocks.
 */
export function findBlocking(command, minSeconds = MIN_SECONDS, platform = process.platform) {
    const found = analyzeDeep(command, minSeconds, platform).blocking;
    return found === null ? null : found.reason;
}

/** {@link findBlocking} on already-prepared text, as a verdict. */
function blockingIn(text, minSeconds, platform = process.platform) {

    // PowerShell has its own delay cmdlet, which may sit inside a block.
    for (const match of text.matchAll(START_SLEEP)) {
        const args = (match[1] ?? '').split(/\s+/u).filter(word => word !== '');
        const seconds = sleepSeconds(args);
        if (seconds !== null && seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} foreground sleep`);
    }

    // A method call, not a command word, so no segment sees it: `$p.WaitForExit()`
    // waits as long as the process runs, and `WaitForExit(600000)` for ten minutes.
    const exited = waitForExitReason(text, minSeconds);
    if (exited !== null) return exited;

    // A loop hides its delay from the per-segment check, so it is matched first.
    const loop = loopReason(text, minSeconds);
    if (loop !== null) return loop;

    // The same holds for a PowerShell loop, whose body is a brace block rather
    // than a `do … done` pair.
    const psLoop = powerShellLoopReason(text, minSeconds);
    if (psLoop !== null) return psLoop;

    // `cmd &` returns immediately — unless a later `wait` joins it back into the
    // foreground, which makes `sleep 300 & wait` block for the full 300 s. Only a
    // bare `wait` *after* the `&` can join it, so `wait; sleep 300 &` is still
    // allowed; inside a loop body the loop pass has already judged it.
    const parts = segments(text);
    const firstWait = parts.findIndex(part => !part.background && BARE_WAIT.test(part.text));
    for (let index = 0; index < parts.length; index += 1) {
        const { text: body, background } = parts[index];
        // `cmd &` returns immediately, so it never holds the turn.
        if (background && !(firstWait >= 0 && firstWait > index)) continue;
        const parsed = commandOf(body);
        if (parsed === null) continue;
        const { word, args } = parsed;

        // POSIX `sleep` and the PowerShell `Sleep` alias.
        if (word === 'sleep' || word === 'start-sleep') {
            const seconds = sleepSeconds(args);
            if (seconds !== null && seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} foreground sleep`);
            continue;
        }

        // `timeout` names a pause on Windows (`/t 300`) and a ceiling on POSIX
        // (`timeout 300 cmd`); both hold the foreground for the duration stated.
        if (word === 'timeout') {
            const seconds = timeoutSeconds(args);
            if (seconds !== null && seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} foreground timeout`);
            continue;
        }

        // `curl --max-time 600` / `wget -T 600` state a transfer ceiling that
        // still freezes the turn for ten minutes when the server stalls.
        if (word === 'curl' || word === 'wget') {
            const transfer = transferSeconds(word, args);
            if (transfer !== null && transfer >= minSeconds) {
                return verdict(KINDS.SLEEP, `a ${formatSeconds(transfer)} transfer timeout`);
            }
        }

        // `tail -f` / `-F` / `--follow` never returns on its own.
        if (word === 'tail' && hasArg(args, FOLLOW)) {
            return verdict(KINDS.FOLLOW, 'a following `tail` that never returns');
        }

        // `Get-Content -Wait` follows the file the same way `tail -f` does.
        // `-Wait:$false` states it does not, so only the bare and true forms count.
        if ((word === 'get-content' || word === 'gc')
            && hasArg(args, [/^-wait(?::\s*(?:true|1|\$true))?$/iu])) {
            return verdict(KINDS.FOLLOW, 'a `Get-Content -Wait` that never returns');
        }

        // `watch` re-runs its command forever.
        if (word === 'watch') {
            if (hasArg(args, SHORT_CIRCUIT)) continue;
            return verdict(KINDS.WATCH, 'a `watch` loop that never returns');
        }

        // `ping` without a bound runs until interrupted, and `ping -n 600` is a
        // bound that still costs ten minutes: the count is read, not just the flag.
        if (word === 'ping' || word === 'ping6') {
            if (!pingBounded(args, platform)) return verdict(KINDS.PING, 'a `ping` without a count that never returns');
            const packets = pingCountSeconds(args);
            if (packets !== null && packets >= minSeconds) return verdict(KINDS.PING, `a ping sending ${packets} packets, about ${formatSeconds(packets)}`);
        }

        // Follow-mode log readers. `-f` only means follow after a `logs` verb:
        // `docker build -f Dockerfile` and `kubectl apply -f x.yaml` name a file,
        // so the flag alone must not match. Testing for the `logs` token instead
        // of a fixed position keeps `docker compose -f box.yml logs -f` working,
        // because compose's own global options would shift the verb along.
        if (word === 'journalctl' && hasArg(args, FOLLOW)) {
            return verdict(KINDS.FOLLOW, 'a follow-mode log reader that never returns');
        }
        // Only flags after the `logs` verb count: `docker compose -f box.yml logs`
        // names a compose file, and that `-f` is not a follow.
        const logsAt = args.indexOf('logs');
        if ((word === 'docker' || word === 'docker-compose' || word === 'kubectl')
            && logsAt >= 0 && hasArg(args.slice(logsAt + 1), FOLLOW)) {
            return verdict(KINDS.FOLLOW, 'a follow-mode log reader that never returns');
        }

        // Dev servers are foreground processes by nature.
        const server = devServerReason(word, args);
        if (server !== null) return server;

        // A process wait with no ceiling holds the turn for as long as the
        // process runs, which can be forever; a ceiling longer than a step is
        // refused as well.
        const processWait = processWaitReason(word, args, minSeconds);
        if (processWait !== null) return processWait;
    }
    return null;
}

/**
 * The direction to try next, keyed by the kind of what was refused.
 *
 * These are directions, not replacement commands. The guard sees one command and
 * no context: a `sleep 300` may be waiting for a process, for a service to come
 * up, or may be padding that does not belong at all, and the three need different
 * fixes. Naming one concrete rewrite would be wrong in the other two cases, and a
 * wrong instruction is worse than a general one because the agent follows it and
 * then fails. What is safe to say is which *kind* of change to consider — that
 * holds whatever the surrounding context turns out to be.
 *
 * The key is the {@link KINDS} value the rule decided on, not a word from the
 * sentence it produced: guidance used to read `reason.includes('watch')`, so
 * rewording a refusal silently dropped it into the generic advice while the
 * tests, asserting the final text, still passed. A new kind with no entry falls
 * back to the generic line, which is the one place that is still a soft failure
 * — and the record below is exhaustive, so a forgotten one is visible.
 *
 * @param {{ kind: string, reason: string }} found - the verdict that refused.
 * @returns {string} one sentence naming the next step.
 */
export function guidanceFor(found) {
    switch (found.kind) {
        // An interactive command needs the flag that removes the prompt; sending
        // it to the background would hang it instead of fixing it, so this kind
        // is answered first.
        case KINDS.INTERACTIVE:
            return 'Make it non-interactive — pass the flag that removes the prompt '
                + '(`sudo -n`, `ssh -o BatchMode=yes`, `python -c`, `psql -c`, `docker run -d`) — '
                + 'or drop it if it only prints and is not needed.';
        // `watch` runs arbitrary commands, including ones that would themselves be
        // a loop or a server; its own kind answers before any of those.
        case KINDS.WATCH:
            return 'Start it in a background job and collect it with job_output; a command that '
                + 're-runs itself is meant to outlive the step that starts it.';
        case KINDS.SERVER:
            return 'Start it in a background job and collect it with job_output; a server is meant '
                + 'to outlive the step that starts it.';
        case KINDS.LOOP:
            return 'Decide what the loop is really waiting for. If it polls a condition, lift the '
                + 'check out of the loop and call it once per step instead; if the loop is genuine '
                + 'work, run the whole loop in a background job and collect it later.';
        case KINDS.SLEEP:
            return 'Say what the delay is waiting for. If it is an external condition, replace the '
                + 'fixed wait with one bounded check; if it only pads time, drop it; if the pause is '
                + 'genuinely part of the work, run it in a background job.';
        case KINDS.FOLLOW:
            return 'Read the end of the log once instead of following it, or run the follower in a '
                + 'background job and collect what it has written so far.';
        case KINDS.PING:
            return 'Bound the run with a packet count, or start it in a background job.';
        case KINDS.PROCESS:
            return 'Start it in a background job and collect it with job_output, or give the wait a '
                + 'timeout (-Timeout for the cmdlets, WaitForExit(30000) for the method) so it '
                + 'returns on its own.';
        // `Receive-Job` has no `-Timeout`; the fix is to stop joining the job.
        case KINDS.RECEIVE:
            return 'Read the job without `-Wait` (`Receive-Job` or `-Wait:$false`) and decide from what '
                + 'it has so far, or end the turn and let the completion notice open the next one.';
        case KINDS.WAIT:
            return 'Pass a shorter timeout_ms, or read the job with job_output({ wait: false }) '
                + 'between steps and decide again.';
        default:
            return 'Start it in a background job and collect it with job_output, or add a bound so it '
                + 'returns on its own.';
    }
}

/**
 * Where the prompt section sits in the assembled system prompt.
 *
 * The host owns section placement through a fixed key table
 * (`dsh-system-prompt` `SECTION_ORDERS`); `getSectionOrder` returns `undefined`
 * for a name that is not in it. That matters because `section()` throws on a
 * non-finite `order`, so omitting the field is not a harmless fallback: the
 * first version anchored on `'TOOL'`, which is not a key, and the section was
 * never registered on any host — silently, since the throw was caught.
 *
 * The section goes right after the tool sections, so the model reads the rule
 * next to the tools it applies to. `TOOL_JOBS` is the last of those on every
 * host version seen so far, and the literal is the fallback for a host that
 * renames the key or lacks the method: a finite order always lands somewhere.
 */
const PROMPT_ORDER_KEY = 'TOOL_JOBS';

const PROMPT_ORDER_FALLBACK = 1601;

/** The order the prompt section registers under on this host. */
function promptOrder(systemPrompt) {
    if (typeof systemPrompt.getSectionOrder !== 'function') return PROMPT_ORDER_FALLBACK;
    const base = systemPrompt.getSectionOrder(PROMPT_ORDER_KEY);
    return Number.isFinite(base) ? base + 1 : PROMPT_ORDER_FALLBACK;
}

/**
 * Mount the guard row.
 *
 * The decision is synchronous and final: `ctx.tools.guard()` runs after the
 * extensible pre-execute policy, and a returned reason cannot be re-granted by
 * a later listener, so registration order does not matter.
 *
 * The row's `config` is read here rather than through a `Config` schema, which
 * keeps the package free of a `@deepseek-ai/schemastery` dependency; cordis
 * passes an unvalidated patch object through untouched. Settings are resolved
 * once per mount, so a malformed patch degrades to the shipped defaults.
 *
 * @param {import('cordis').Context} ctx - the row's cordis context.
 * @param {unknown} [config] - the `config` of the patch row, if any.
 * @returns {() => void} the disposer that removes the guard.
 */
export function apply(ctx, config) {
    const { shellTools, scriptPathTools, minSeconds, maxWaitMs, pollRepeat, pollWindowMs } = resolveSettings(config);
    // Prevention first: state the rule so the guard rarely has to fire. The seam
    // is optional — a host without `systemPrompt` keeps enforcement and loses only
    // this hint, which is why it is not in `inject`.
    const sectionDisposers = [];
    try {
        const systemPrompt = ctx.systemPrompt;
        if (typeof systemPrompt?.section === 'function') {
            const disposer = systemPrompt.section({
                name: 'dsh-sleep-guard:foreground-waits',
                order: promptOrder(systemPrompt),
                text: () => PROMPT_TEXT,
            });
            if (typeof disposer === 'function') sectionDisposers.push(disposer);
        }
    } catch {
        // A host without the prompt seam must not lose the guard over a hint.
    }
    // Cordis collects what `apply` returns; this row returns the guard's disposer,
    // so the section's is chained onto it or it would outlive an unload.
    const releaseSections = () => {
        for (const dispose of sectionDisposers) {
            try { dispose(); } catch { /* unloading must not throw */ }
        }
    };
    // Refusal logging is deliberately bounded: a guard that fires in a loop must
    // not turn the session log into a megabyte of one-line warnings. Two limits
    // apply, both per mount — a total cap and a minimum gap between lines.
    // Logging must never be the reason a tool call fails, so it is also guarded:
    // `checkGuards()` calls the guard without a try/catch of its own.
    let logged = 0;
    let lastLogAt = 0;
    let suppressed = 0;
    const note = (reason) => {
        try {
            const now = Date.now();
            if (logged >= LOG_LIMIT || now - lastLogAt < LOG_GAP_MS) {
                suppressed += 1;
                return;
            }
            logged += 1;
            lastLogAt = now;
            const tail = suppressed === 0 ? '' : ` (${suppressed} more refusal(s) not logged)`;
            suppressed = 0;
            ctx.logger?.warn?.(`[dsh-sleep-guard] refused ${reason}${tail}`);
        } catch {
            // A broken logger is not worth failing a tool call over.
        }
    };
    // An agent that has been refused several times is usually rephrasing the same
    // intent rather than changing the approach. Saying so is cheaper than another
    // round of "a different command that blocks the same way", and it needs no
    // judgement about the command itself.
    //
    // The count is per agent, not per mount: one mounted row serves every agent
    // in the process, so a single counter charged another agent's refusals to
    // this one and escalated its wording for work it never did. A caller with no
    // agent scope shares one bucket.
    const refusalCounts = new WeakMap();
    const unscope = { refused: 0 };
    const bucketOf = (exec) => {
        const agent = exec?.agent;
        if (agent === null || (typeof agent !== 'object' && typeof agent !== 'function')) return unscope;
        let bucket = refusalCounts.get(agent);
        if (bucket === undefined) {
            bucket = { refused: 0 };
            refusalCounts.set(agent, bucket);
        }
        return bucket;
    };
    const countTail = (exec) => {
        const bucket = bucketOf(exec);
        bucket.refused += 1;
        return bucket.refused >= REPEAT_AT
            ? ` This is refusal #${bucket.refused} in this session: rephrasing the same intent will keep `
                + 'failing, so change the approach rather than the wording.'
            : '';
    };
    // Records a run and reports how many times the command has now run inside the
    // window. Only reached for calls that are about to be allowed, so a refusal
    // never advances the count: a refused command did not run, and letting it
    // count would make the table grow from attempts rather than executions.
    // Per agent for the same reason as the refusal count: two agents iterating on
    // the same build must not be charged each other's repeats.
    const pollCounters = new WeakMap();
    const unscopedPoll = pollRepeat > 0 ? createPollCounter(pollRepeat, pollWindowMs) : () => 0;
    const countPoll = (exec, command, now) => {
        if (pollRepeat <= 0) return 0;
        const agent = exec?.agent;
        if (agent === null || (typeof agent !== 'object' && typeof agent !== 'function')) return unscopedPoll(command, now);
        let counter = pollCounters.get(agent);
        if (counter === undefined) {
            counter = createPollCounter(pollRepeat, pollWindowMs);
            pollCounters.set(agent, counter);
        }
        return counter(command, now);
    };
    const guardDisposer = ctx.tools.guard((exec) => {
        try {
            const toolName = typeof exec?.name === 'string' ? exec.name : '';
            const args = exec?.arguments;
            if (args === null || typeof args !== 'object') return undefined;
            // A blocking wait costs the turn exactly like a foreground delay, but
            // it carries a ceiling instead of a command, so it is judged first.
            const waiting = waitReason(toolName, args, maxWaitMs);
            if (waiting !== null) {
                note(waiting.reason);
                // `wait_agent` has no job to read: its completion arrives as a
                // notice that opens the next turn. Telling the model to "read the
                // job" here sent it to `job_output` with an id that is not a job,
                // and telling it to retry with a shorter timeout taught it to
                // split one wait into N - both directions were wrong.
                const advice = toolName === 'wait_agent'
                    ? 'End the turn; the subagent completion notice opens the next one. '
                        + 'Do not retry with a smaller timeout.'
                    : `Pass a timeout_ms of ${maxWaitMs} or less, or read the job with `
                        + '`job_output({ wait: false })` between steps and decide again.';
                return `Refusing ${waiting.reason}: it would hold the whole turn. ${advice}${countTail(exec)}`;
            }
            if (!shellTools.has(toolName)) return undefined;
            // File contents are not part of this call; do not read or guess them.
            // Only a tool that declares `script_path` can be excused this way: the
            // host accepts undeclared arguments, so trusting the property alone let
            // any caller switch the guard off for one call by adding it.
            if (scriptPathTools.has(toolName)
                && typeof args.script_path === 'string' && args.script_path !== '') return undefined;
            const command = args.command;
            // Two classes, exempted differently. A delay is excused by
            // `run_in_background`, because the job returns at once. A command that
            // waits for a person is not: a background job has no stdin, so it
            // hangs, never settles, and never notifies. Both text layers are read
            // once, including the command an interpreter is asked to run.
            const findings = typeof command === 'string' ? analyzeDeep(command, minSeconds, process.platform) : null;
            const interactive = findings === null ? null : findings.interactive;
            const backgrounded = args.run_in_background === true;
            const blocking = interactive !== null
                ? interactive
                : (backgrounded || findings === null ? null : findings.blocking);
            if (blocking !== null) {
                note(blocking.reason);
                const consequence = interactive !== null
                    ? 'a background job has no stdin'
                    : 'it would hold the whole turn';
                return `Refusing ${stripInteractivePrefix(blocking.reason)}: ${consequence}. `
                    + `${guidanceFor(blocking)}${countTail(exec)}`;
            }
            // Polling: the same check run over and over instead of waiting properly.
            // Counted for foreground calls only — a backgrounded command is not the
            // shape this rule is about, and a refused command never ran, so it is
            // not counted either (see below).
            if (pollRepeat > 0 && !backgrounded) {
                const repeats = countPoll(exec, command, Date.now());
                if (repeats > pollRepeat) {
                    note(`a command repeated ${repeats} times in ${Math.round(pollWindowMs / 1000)}s`);
                    return `Refusing to run the same command ${repeats} times in `
                        + `${Math.round(pollWindowMs / 1000)}s: that is polling, and each round costs a full turn. `
                        + 'Wait properly instead — start the work with run_in_background and collect it '
                        + `with job_output, or end the turn and let the completion notice wake you.${countTail(exec)}`;
                }
            }
            return undefined;
        } catch (error) {
            // A detector bug must never block an unrelated command, but it must
            // not vanish either: a silent guard looks like the plugin working.
            note(`a detector error (${error?.message ?? error})`);
            return undefined;
        }
    });
    // One disposer for the whole row: the guard's, plus the prompt section's.
    return () => {
        try { guardDisposer(); } catch { /* unloading must not throw */ }
        releaseSections();
    };
}
