/**
 * Command words: wrappers, runners and the options each consumes, so the
 * real command behind `sudo -u root sleep 300` or `npx vite` is read.
 */

export {
    WRAPPERS,
    WRAPPER_VALUE_OPTIONS,
    MULTICALL,
    LAUNCHERS,
    LAUNCHER_VALUE_OPTIONS,
    PACKAGE_MANAGERS,
    SHELL_KEYWORDS,
    basename,
    skipWrapperOptions,
    skipLauncherOptions,
    stripAssignment,
    commandOf,
    hasArg,
};

/** Words that may precede the real command in a segment. */
const WRAPPERS = new Set(['sudo', 'env', 'nohup', 'time', 'command', 'exec', 'nice', 'stdbuf']);

/**
 * Options each wrapper consumes a separate value for, so that value is skipped
 * instead of being read as the command word (`sudo -u root sleep 300`).
 */
const WRAPPER_VALUE_OPTIONS = new Map([
    ['sudo', new Set(['-u', '--user', '-g', '--group', '-p', '--prompt', '-C', '--close-from', '-r', '--role', '-t', '--type', '-D', '--chdir', '-R', '--chroot', '-T', '--command-timeout', '-U', '--other-user'])],
    ['env', new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string', '-P', '--path'])],
    ['nice', new Set(['-n', '--adjustment'])],
    ['time', new Set(['-f', '--format', '-o', '--output'])],
    ['stdbuf', new Set(['-i', '--input', '-o', '--output', '-e', '--error'])],
    ['exec', new Set(['-a'])],
]);

/** Busybox-style dispatchers: the applet that follows is the real command. */
const MULTICALL = new Set(['busybox']);

/** Runners that execute the command named after them. */
const LAUNCHERS = new Set(['npx', 'bunx', 'pnpx']);

const LAUNCHER_VALUE_OPTIONS = new Set(['-p', '--package', '-c', '--call']);

/** Package managers, whose `dlx`/`exec` subcommand runs another command. */
const PACKAGE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun']);

/**
 * Shell keywords that may sit in front of a command in a segment.
 *
 * `segments()` splits at `;`, so `if true; then sleep 300; fi` reaches the
 * per-segment check as `then sleep 300`: without this the word `then` is read as
 * the command and the sleep is never seen. `do`, `done`, `while` and `fi` are
 * deliberately absent: `for i in 1 2; do sleep 60; echo $i` (no `done`) is a
 * documented fail-open case, and skipping `do` there would turn it into a
 * refusal.
 */
const SHELL_KEYWORDS = new Set(['if', 'then', 'else', 'elif', '!']);

/**
 * Runtimes that run a command in a container or another environment.
 *
 * `docker exec box sleep 300` holds the turn exactly like a bare `sleep 300`;
 * the command word used to be `docker`, so the delay was invisible.
 */
const CONTAINER_RUNTIMES = new Set(['docker', 'podman', 'nerdctl', 'kubectl', 'wsl']);

/** Container-runtime options that consume the next word as their value. */
const CONTAINER_VALUE_OPTIONS = new Set([
    '-e', '--env', '-u', '--user', '-w', '--workdir', '-v', '--volume',
    '-p', '--publish', '--name', '-n', '--namespace', '-c', '--context',
    '--network', '--mount', '--env-file', '--entrypoint', '--platform',
    '-l', '--label', '--restart', '--memory', '-m', '--cpus', '--hostname',
    '-h', '--detach-keys', '--log-driver', '--add-host', '--dns', '--device',
    '--group-add', '--ipc', '--pid', '--uts', '--userns', '--tmpfs',
    '--ulimit', '--expose', '--cap-add', '--cap-drop', '--security-opt',
    '--sysctl', '--volumes-from', '--link', '--network-alias', '--pull',
    '--stop-signal', '--stop-timeout', '--shm-size', '--gpus',
]);

/** `docker compose` global options that consume a value. */
const COMPOSE_VALUE_OPTIONS = new Set([
    '-f', '--file', '-p', '--project-name', '--env-file', '--profile',
    '--project-directory', '--ansi', '--parallel',
]);

/** `wsl` options that consume a value. */
const WSL_VALUE_OPTIONS = new Set(['-d', '--distribution', '-u', '--user', '--cd', '--shell-type', '--vhd']);

/** `docker run` flags that detach: the call returns at once, so it never holds. */
const CONTAINER_DETACH = new Set(['-d', '--detach']);

/**
 * The basename of a path-like word, without a Windows executable suffix.
 *
 * `.com` matters for the commands whose executable carries it: `more.com` is the
 * Windows pager, and reading it as `more.com` hid it from the interactive list.
 */
function basename(word) {
    const base = word.split(/[\\/]/u).pop() ?? '';
    return base.replace(/\.(?:exe|cmd|bat|com)$/iu, '').toLowerCase();
}

/**
 * Step over a wrapper and its own options.
 *
 * @param {string} wrapper - lower-cased wrapper word.
 * @param {string[]} words - the segment's words.
 * @param {number} start - index just after the wrapper.
 * @returns {number | null} index of the wrapper's command, or null when the
 *   wrapper never runs a command (`command -v sleep` only prints a path).
 */
function skipWrapperOptions(wrapper, words, start) {
    const valueOptions = WRAPPER_VALUE_OPTIONS.get(wrapper);
    let i = start;
    while (i < words.length) {
        const token = words[i];
        if (token === '--') return i + 1;
        if (!token.startsWith('-')) return i;
        // `command -v` / `-V` look the command up instead of running it.
        if (wrapper === 'command' && (token === '-v' || token === '-V')) return null;
        i += valueOptions !== undefined && valueOptions.has(token) ? 2 : 1;
    }
    return i;
}

/**
 * Step over a runner and its options.
 *
 * @param {string[]} words - the segment's words.
 * @param {number} start - index just after the runner.
 * @returns {number} index of the command the runner will start.
 */
function skipLauncherOptions(words, start) {
    let i = start;
    while (i < words.length && words[i].startsWith('-')) {
        i += LAUNCHER_VALUE_OPTIONS.has(words[i]) ? 2 : 1;
    }
    return i;
}

/**
 * Step over a runtime's options, returning the index of the next word.
 *
 * `--` ends the options; a word that does not start with `-` ends them too. When
 * `stopAt` names a flag that means the call returns immediately (`-d`), `-1` is
 * returned so the caller can allow the whole command.
 *
 * @param {string[]} words
 * @param {number} start
 * @param {Set<string>} valueOptions - options that consume the next word.
 * @param {Set<string> | null} stopAt - flags that end the analysis early.
 * @returns {number} index of the first non-option word, or -1 for `stopAt`.
 */
function skipRuntimeOptions(words, start, valueOptions, stopAt) {
    let i = start;
    while (i < words.length) {
        const token = words[i];
        if (token === '--') return i + 1;
        if (!token.startsWith('-')) return i;
        if (stopAt !== null && stopAt.has(token)) return -1;
        i += valueOptions.has(token) ? 2 : 1;
    }
    return i;
}

/**
 * The command a container runtime or `wsl` is asked to run.
 *
 * @param {string[]} words - the segment's words.
 * @param {number} i - index of the runtime word.
 * @param {string} word - lower-cased runtime word.
 * @returns {number | null} index of the command, or null when the call runs no
 *   command in the foreground (a detached run, `docker ps`, `wsl --list`).
 */
function containerCommand(words, i, word) {
    let j = i + 1;
    if (word === 'wsl') {
        while (j < words.length) {
            const token = words[j];
            if (token === '--' || token === '-e' || token === '--exec') { j += 1; continue; }
            if (WSL_VALUE_OPTIONS.has(token)) { j += 2; continue; }
            if (token.startsWith('-')) { j += 1; continue; }
            break;
        }
        return j < words.length ? j : null;
    }
    if (word === 'kubectl') {
        // Only `exec` runs a command; `kubectl run` creates a pod and returns.
        j = skipRuntimeOptions(words, j, CONTAINER_VALUE_OPTIONS, null);
        if (j < 0 || words[j] !== 'exec') return null;
        j = skipRuntimeOptions(words, j + 1, CONTAINER_VALUE_OPTIONS, null);
        if (j < 0 || j >= words.length) return null;
        // The pod name, then options such as `-c main`, then `--`.
        j = skipRuntimeOptions(words, j + 1, CONTAINER_VALUE_OPTIONS, null);
        return j >= 0 && j < words.length ? j : null;
    }
    if ((word === 'docker' || word === 'podman') && words[j] === 'compose') {
        j = skipRuntimeOptions(words, j + 1, COMPOSE_VALUE_OPTIONS, null);
    } else {
        j = skipRuntimeOptions(words, j, CONTAINER_VALUE_OPTIONS, null);
    }
    if (j < 0 || j >= words.length) return null;
    const verb = words[j];
    if (verb !== 'exec' && verb !== 'run') return null;
    // Options between the verb and the container/image name; a detached `run`
    // returns at once and never holds the turn.
    j = skipRuntimeOptions(words, j + 1, CONTAINER_VALUE_OPTIONS, CONTAINER_DETACH);
    if (j < 0 || j >= words.length) return null;
    // The container name (exec) or image name (run), then the command.
    j = skipRuntimeOptions(words, j + 1, CONTAINER_VALUE_OPTIONS, null);
    return j >= 0 && j < words.length ? j : null;
}

/**
 * Strip a leading PowerShell assignment, leaving the statement it assigns.
 *
 * PowerShell writes `$out = sleep 300`, and the value after `=` may itself be a
 * command — the assignment does not hide it, it only prefixes it. Splitting on
 * whitespace leaves `$out`, `=`, `sleep`, so a word-level test would either take
 * `$out` for the command or drop `sleep` along with the operator. Stripping the
 * prefix from the text keeps `sleep 300` as the statement, which is what runs.
 *
 * Also covers the no-space form (`$out=sleep 300`), member and scoped targets
 * (`$a.b`, `$script:x`, `$env:PATH`) and `$null =`. Only a `$`-prefixed left side
 * is stripped: `$x sleep 300` is not valid PowerShell, and leaving it alone keeps
 * the rule from guessing.
 *
 * @param {string} segment
 * @returns {string} the segment with any leading assignment prefix removed.
 */
function stripAssignment(segment) {
    let text = segment;
    // A few in a row is legal (`$a = $b = sleep 300`); the cap stops a pathological
    // line from spinning the loop.
    for (let i = 0; i < 8; i += 1) {
        const stripped = text.replace(/^\s*\$[\w.:]+\s*=\s*/u, '');
        if (stripped === text) break;
        text = stripped;
    }
    return text;
}

/**
 * The command word of a segment, with leading assignments, wrappers, and
 * command runners skipped.
 *
 * The word is reduced to its basename so `/usr/bin/sleep`, `./sleep`, `../bin/sleep`
 * and `C:/Windows/System32/PING.EXE` all compare as `sleep` / `ping`. Only a plain
 * basename is produced; no filesystem lookup happens here.
 *
 * @param {string} segment
 * @returns {{ word: string, args: string[] } | null} null when the segment never
 *   runs a command.
 */
function commandOf(segment) {
    const words = stripAssignment(segment).split(/\s+/u).filter(word => word !== '');
    let i = 0;
    while (i < words.length) {
        // A brace or subshell opener is not the command: `{ sleep 300; }`,
        // `( sleep 300 )` and `$(sleep 300)` all run the sleep.
        const stripped = words[i].replace(/^\$?[{(]+/u, '');
        if (stripped === '') { i += 1; continue; }
        if (stripped !== words[i]) {
            // `(sleep 300)` and `$(sleep 300)` close at the end of the segment,
            // and the closing paren is glued to the last argument. Only a
            // segment that opened with `(` / `$(` is touched.
            const last = words.length - 1;
            words[last] = words[last].replace(/\)+$/u, '');
        }
        const word = basename(stripped);
        // `VAR=value` prefixes are not the command itself.
        if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[i])) { i += 1; continue; }
        if (SHELL_KEYWORDS.has(word)) { i += 1; continue; }
        if (MULTICALL.has(word)) { i += 1; continue; }
        if (WRAPPERS.has(word)) {
            const next = skipWrapperOptions(word, words, i + 1);
            if (next === null) return null;
            i = next;
            continue;
        }
        if (LAUNCHERS.has(word)) { i = skipLauncherOptions(words, i + 1); continue; }
        if (PACKAGE_MANAGERS.has(word) && (words[i + 1] === 'dlx' || words[i + 1] === 'exec')) {
            // `npm exec -- sleep 300` and `pnpm dlx --yes -- sleep 300`: the
            // runner's own options and the `--` separator sit before the command.
            i = skipLauncherOptions(words, i + 2);
            continue;
        }
        if (CONTAINER_RUNTIMES.has(word)) {
            const next = containerCommand(words, i, word);
            // When the runtime runs no command in the foreground (`docker ps`,
            // `docker logs -f`, a detached run), the runtime word itself is what
            // the other rules read: `docker logs -f` must still be seen as a
            // follower.
            if (next === null) return { word, args: words.slice(i + 1) };
            i = next;
            continue;
        }
        return { word, args: words.slice(i + 1) };
    }
    return { word: '', args: [] };
}

/** Whether any argument matches one of the given patterns. */
function hasArg(args, patterns) {
    return args.some(arg => patterns.some(pattern => pattern.test(arg)));
}
