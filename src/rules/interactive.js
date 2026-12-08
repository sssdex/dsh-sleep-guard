/**
 * Commands that stop for a person: a password prompt, a pager, an editor, a
 * REPL, a container handed the terminal.
 */

import { basename, stripAssignment, hasArg } from '../parse.js';
import { SHORT_CIRCUIT } from './shared.js';

export {
    interactiveReason,
};

/**
 * `-o BatchMode=yes`, the one `-o` value that actually removes the prompt.
 *
 * An earlier version treated any `-o` as safe, so `ssh -o ConnectTimeout=5 host`
 * was allowed while it still asks for a password. The value is either joined
 * (`-oBatchMode=yes`) or the next word, and `=yes` is the only setting that
 * turns the prompt off.
 *
 * @param {string[]} args
 * @returns {boolean}
 */
function hasBatchMode(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (/^-oBatchMode=yes$/iu.test(arg)) return true;
        if (arg === '-o' && /^BatchMode=yes$/iu.test(args[i + 1] ?? '')) return true;
    }
    return false;
}

/**
 * Commands that stop and wait for a person instead of returning on their own.
 *
 * A different failure from a sleep: the delay has no end, and the prompt is
 * usually invisible — the agent sees a call that simply never returns. `sudo`
 * without `-n` asks for a password on a terminal nobody reads; `ssh` without
 * `BatchMode` asks the same; `vim` and `less` wait for keystrokes.
 *
 * Recognised by the command word plus the flag that would make it
 * non-interactive. `safe` is a predicate, not a list of patterns, because the
 * flags are not independent: `-o ConnectTimeout=5` is not `-o BatchMode=yes`,
 * and only the pair decides. Anything the predicate does not cover is refused
 * rather than guessed at.
 */
const INTERACTIVE_TOOLS = new Map([
    ['sudo', {
        safe: (args) => hasArg(args, [/^-n$/u, /^--non-interactive$/u]),
        why: '`sudo` waits for a password',
    }],
    ['ssh', {
        // `-T` disables the pseudo-terminal; `BatchMode` disables the prompt.
        safe: (args) => hasBatchMode(args) || hasArg(args, [/^-T$/u]),
        why: '`ssh` waits for a password or host-key answer',
    }],
    ['scp', { safe: hasBatchMode, why: '`scp` waits for a password or host-key answer' }],
    ['sftp', { safe: hasBatchMode, why: '`sftp` waits for a password' }],
    ['less', {
        safe: (args) => hasArg(args, [/^-[A-Za-z]*F[A-Za-z]*$/u, /^--quit-if-one-screen$/u]),
        why: '`less` waits for keystrokes',
    }],
    ['more', { safe: () => false, why: '`more` waits for keystrokes' }],
    ['vi', { safe: () => false, why: '`vi` is a full-screen editor' }],
    ['vim', { safe: () => false, why: '`vim` is a full-screen editor' }],
    ['nvim', { safe: () => false, why: '`nvim` is a full-screen editor' }],
    ['nano', { safe: () => false, why: '`nano` is a full-screen editor' }],
    ['emacs', { safe: (args) => hasArg(args, [/^--batch$/u]), why: '`emacs` at a terminal waits for keystrokes' }],
    ['top', { safe: (args) => hasArg(args, [/^-b$/u, /^--batch-mode$/u]), why: '`top` runs a full-screen display' }],
    ['htop', { safe: () => false, why: '`htop` runs a full-screen display' }],
    ['man', {
        // `-P cat` / `--pager=cat` sends the page to a program instead of a pager,
        // so it returns. Only a program that is not itself a pager counts.
        safe: (args) => manPagedToProgram(args),
        why: '`man` opens a pager',
    }],
    ['read-host', { safe: () => false, why: '`Read-Host` waits for typed input' }],
    ['get-credential', { safe: () => false, why: '`Get-Credential` opens a credential prompt' }],
    ['enter-pssession', { safe: () => false, why: '`Enter-PSSession` opens an interactive remote session' }],
    // `ftp -s:script` reads its commands from a file and exits.
    ['ftp', { safe: (args) => hasArg(args, [/^-s:/iu]), why: '`ftp` waits for commands at its prompt' }],
    ['telnet', { safe: () => false, why: '`telnet` opens an interactive session' }],
    ['pause', { safe: () => false, why: '`pause` waits for a keypress' }],
]);

/**
 * Shells asked to stay open after their command finishes.
 *
 * `bash -i`, `pwsh -NoExit` and `cmd /k` keep reading stdin, which nothing can
 * answer. A shell with `-c` / `-Command` and no such flag runs its command and
 * exits, so only these flags count.
 */
const PERSISTENT_SHELLS = new Map([
    ['bash', [/^-[a-z]*i[a-z]*$/u]],
    ['sh', [/^-[a-z]*i[a-z]*$/u]],
    ['zsh', [/^-[a-z]*i[a-z]*$/u]],
    ['fish', [/^-i$/u, /^--interactive$/u]],
    ['pwsh', [/^-noexit$/iu]],
    ['powershell', [/^-noexit$/iu]],
    ['cmd', [/^\/k$/iu, /^\/\/k$/iu]],
]);

/**
 * Interpreters whose bare form reads stdin forever.
 *
 * Handled apart from {@link INTERACTIVE_TOOLS} because the decision is not a flag
 * lookup: `node test/x.mjs` and `python setup.py` run a file and exit, which is
 * exactly what a batch call looks like. Only the form with no script argument
 * waits.
 */
const INTERPRETERS = new Set(['node', 'python', 'python3', 'irb', 'psql', 'mysql', 'redis-cli', 'sqlite3', 'ghci']);

/**
 * Flags that put an interpreter in batch mode instead of a REPL.
 *
 * Help and version flags are not listed: `interactiveReason` checks
 * {@link SHORT_CIRCUIT} on every interpreter before it looks at the first
 * argument, so a `--version` here would be unreachable.
 */
const BATCH_FLAGS = new Set([
    '-c', '--command', '--eval', '-e', '-m', '--module', '-p', '--print',
    '-f', '--file', '--execute', '-q', '--quiet', '-batch', '--batch',
]);

/**
 * Interpreters that take a database or module name as their first argument and
 * still open a prompt — `psql mydb` connects and waits, it does not run a file.
 *
 * They are excluded from the "a bare non-flag argument means batch" shortcut,
 * which is right for `node script.mjs` and wrong here.
 */
const PROMPT_WITH_ARGUMENT = new Set(['psql', 'mysql', 'redis-cli', 'sqlite3', 'ghci', 'irb']);

/** Flags that make a file command ask before each action. */
const CONFIRM_FLAGS = [/^-i$/u, /^--interactive$/u];

/** Commands whose `-i` prompts before each action. */
const CONFIRM_TOOLS = new Set(['rm', 'cp', 'mv', 'ln']);

/**
 * Wrappers that run their command with the same terminal attached.
 *
 * `commandOf` steps over every wrapper to find a delay, but an interactive check
 * must stop at the wrapper that *is* the thing prompting (`sudo`). These are the
 * ones that only pass the terminal through: `nohup sudo apt update` still asks
 * for a password, so the `sudo` behind them has to be reached.
 *
 * `sudo` is absent because it prompts itself — but `sudo -n` declares that it
 * will not, so the command behind it is the one that waits (`sudo -n vim x`).
 * `env` is here for the same reason: it sets variables and passes the terminal
 * along, and its own options are stepped over with their values.
 */
const TRANSPARENT_WRAPPERS = new Set(['nohup', 'time', 'nice', 'stdbuf', 'command', 'exec', 'env']);

/** Flags that make `sudo` declare that it will not prompt. */
const SUDO_NON_INTERACTIVE = new Set(['-n', '--non-interactive']);

/** Options these transparent wrappers consume a separate value for. */
const TRANSPARENT_VALUE_OPTIONS = new Map([
    ['nice', new Set(['-n', '--adjustment'])],
    ['time', new Set(['-f', '--format', '-o', '--output'])],
    ['stdbuf', new Set(['-i', '--input', '-o', '--output', '-e', '--error'])],
    ['exec', new Set(['-a'])],
    ['command', new Set()],
    ['env', new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string', '-P', '--path'])],
]);

/**
 * The first word of a segment, after transparent wrappers are skipped.
 *
 * `commandOf` steps over `sudo` to reach the command it runs, which is right for
 * a delay — `sudo sleep 300` blocks because of the sleep — but wrong for an
 * interactive check, where `sudo` itself is the thing that prompts. So this
 * stops at a `sudo` that may prompt, and walks through one that said it will
 * not, and through the wrappers that only pass the terminal along.
 *
 * @param {string} segment
 * @returns {{ word: string, args: string[] } | null}
 */
function headOf(segment) {
    const words = stripAssignment(segment).split(/\s+/u).filter(word => word !== '');
    let i = 0;
    while (i < words.length) {
        // `VAR=value` prefixes are not the command itself.
        if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[i])) { i += 1; continue; }
        const word = basename(words[i]);
        if (word === 'sudo') {
            // The wrapper that prompts is the answer, unless it said it will not.
            if (!words.slice(i + 1).some(arg => SUDO_NON_INTERACTIVE.has(arg))) break;
            i += 1;
            while (i < words.length && words[i].startsWith('-')) i += 1;
            continue;
        }
        if (!TRANSPARENT_WRAPPERS.has(word)) break;
        const valueOptions = TRANSPARENT_VALUE_OPTIONS.get(word);
        i += 1;
        while (i < words.length && words[i].startsWith('-')) {
            i += valueOptions !== undefined && valueOptions.has(words[i]) ? 2 : 1;
        }
    }
    if (i >= words.length) return null;
    return { word: basename(words[i]), args: words.slice(i + 1) };
}

/** Programs that print a page and exit, so `man -P <one>` does not wait. */
const MAN_NON_PAGERS = new Set(['cat', 'bat', 'col', 'true', 'tee']);

/**
 * Whether `man` was told to send its page to a program that just prints.
 *
 * `-P cat` and `--pager=cat` are the standard non-interactive forms; naming a
 * pager (`--pager=less`) still waits, so the value is checked and not the flag.
 *
 * @param {string[]} args
 * @returns {boolean}
 */
function manPagedToProgram(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        const joined = /^--pager=(.*)$/iu.exec(arg);
        const value = joined !== null ? joined[1] : (arg === '-P' ? args[i + 1] : undefined);
        if (value === undefined) continue;
        if (MAN_NON_PAGERS.has(basename(value.replace(/^['"]|['"]$/gu, '')))) return true;
    }
    return false;
}

/**
 * The reason a command waits for a person, if any.
 *
 * @param {string} segment - one simple command, quote-stripped.
 * @returns {string | null} a reason, or null when the command runs unattended.
 */
function interactiveReason(segment) {
    const parsed = headOf(segment);
    if (parsed === null) return null;
    const { word, args } = parsed;

    const tool = INTERACTIVE_TOOLS.get(word);
    if (tool !== undefined) {
        // `--version` / `--help` print and return for every one of these.
        if (hasArg(args, SHORT_CIRCUIT)) return null;
        if (tool.safe(args)) return null;
        return tool.why;
    }

    if (CONFIRM_TOOLS.has(word) && hasArg(args, CONFIRM_FLAGS)) {
        return `\`${word} -i\` asks before each action`;
    }

    // `… | Out-Host -Paging` prints a screen and waits for a key.
    if (word === 'out-host' && hasArg(args, [/^-paging$/iu])) {
        return '`Out-Host -Paging` waits for the next page';
    }

    // A shell asked to stay interactive keeps reading stdin after its command.
    // Only the shell's own leading options count: `bash install.sh -i` passes
    // `-i` to the script, and `pwsh -File build.ps1 -NoExit` does the same.
    // `/` is an option only for `cmd`; elsewhere `/tmp/x.sh` is a script path.
    const persistent = PERSISTENT_SHELLS.get(word);
    if (persistent !== undefined) {
        const slashOptions = word === 'cmd';
        for (let k = 0; k < args.length; k += 1) {
            const arg = args[k];
            if (!arg.startsWith('-') && !(slashOptions && arg.startsWith('/'))) break;
            if (persistent.some((pattern) => pattern.test(arg))) {
                return `\`${word}\` is asked to keep the session open and wait for input`;
            }
        }
    }

    // An interpreter asked to run a file exits when the file ends; only a form with
    // no script and no batch flag reads stdin. `node test/x.mjs` and `python
    // setup.py` are batch; a database client given a name is not — it connects and
    // waits for input.
    if (INTERPRETERS.has(word)) {
        if (hasArg(args, SHORT_CIRCUIT)) return null;
        const first = args.find(arg => arg !== '');
        if (first === undefined) return `an interactive \`${word}\` reads stdin forever`;
        if (BATCH_FLAGS.has(first)) return null;
        const prompts = PROMPT_WITH_ARGUMENT.has(word);
        // A bare script argument runs a file and exits, unless this client treats
        // its first argument as a database to open.
        if (!first.startsWith('-') && !prompts) return null;
        if (/^-i$/u.test(first) || /^--interactive$/u.test(first)) {
            return `\`${word} -i\` starts an interactive session`;
        }
        if (prompts) return `\`${word}\` without a batch flag opens a prompt`;
        // Unknown flag: the run may still be a script (`-X utf8 file.py`), so this
        // fails open rather than refusing a batch invocation.
        return null;
    }

    // `docker run/exec -it` hands the container the terminal.
    if (word === 'docker' || word === 'podman') {
        const verb = args.find(arg => !arg.startsWith('-')) ?? '';
        if ((verb === 'run' || verb === 'exec') && hasArg(args, [/^-[a-z]*i[a-z]*$/u, /^--interactive$/u])) {
            return `\`${word} ${verb} -i\` attaches an interactive terminal`;
        }
    }

    return null;
}
