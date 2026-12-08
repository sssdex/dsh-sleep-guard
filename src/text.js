/**
 * Text every detector reads: here-string and heredoc bodies blanked, quoted
 * passages reduced to a placeholder word, redirections and comments dropped, the
 * line cut into simple-command segments.
 *
 * Only what a caller outside this file needs is exported: the two helpers used
 * by `dropHereStrings`/`dropHeredocs` stay private to it.
 */

export {
    MAX_SCAN_CHARS,
    dropHereStrings,
    dropHeredocs,
    stripQuoted,
    dropRedirections,
    dropComments,
    segments,
};

/**
 * Longest command line analyzed in full.
 *
 * Real shell calls sit around 250 characters at the median in the session
 * corpus this was measured against; the longest hand-written one was about
 * 2.5 KB. A command past this bound is almost certainly a generated blob, and
 * scanning it whole costs milliseconds per tool call for no benefit. The head
 * is analyzed and the tail is not, which fails open: a delay past the cut is
 * allowed rather than guessed at.
 */
const MAX_SCAN_CHARS = 65536;

/**
 * Blank out the lines between an opener and its terminator.
 *
 * Heredoc bodies and PowerShell here-string bodies are the same shape to this
 * file: file contents or source text, not commands. Reading the body as a
 * command line refuses an innocent script writer, and — worse — an embedded
 * loop reads as a shell loop and the apostrophes inside it close `stripQuoted`
 * at the wrong place, exposing the rest of the body to every later stage.
 *
 * The opener is found by `openOf`, which returns the terminator a line opens
 * or `''` when it opens none. The terminator line is blanked too; what follows
 * it is a command again.
 *
 * @param {string} command - the raw shell command.
 * @param {(line: string) => string} openOf - finds the opener on one line.
 * @returns {string} the command with the bodies blanked out.
 */
function dropBodies(command, openOf) {
    const lines = command.split('\n');
    if (lines.length === 1) return command;
    const kept = [];
    let terminator = '';
    for (const line of lines) {
        if (terminator !== '') {
            if (line.trim() === terminator) terminator = '';
            kept.push('');
            continue;
        }
        kept.push(line);
        const opened = openOf(line);
        if (opened !== '') terminator = opened;
    }
    return kept.join('\n');
}

/**
 * The terminator a line's PowerShell here-string opener names, or `''`.
 *
 * `$script = @' … '@` — and the `@" … "@` form — opens at the end of a line.
 *
 * @param {string} line
 * @returns {string}
 */
function hereStringTerminator(line) {
    const opened = /@(['"])\s*$/u.exec(line);
    return opened === null ? '' : `${opened[1]}@`;
}

/**
 * Drop PowerShell here-string bodies.
 *
 * @param {string} command - the raw shell command.
 * @returns {string} the command with here-string bodies blanked out.
 */
function dropHereStrings(command) {
    if (!command.includes("@'") && !command.includes('@"')) return command;
    return dropBodies(command, hereStringTerminator);
}

/**
 * Drop heredoc bodies.
 *
 * `cat > run.sh <<'EOF'` is followed by file contents, not by commands.
 *
 * @param {string} command - the raw shell command.
 * @returns {string} the command with heredoc bodies blanked out.
 */
function dropHeredocs(command) {
    if (!command.includes('<<')) return command;
    return dropBodies(command, (line) => line.includes('<<<') ? '' : heredocTerminator(line));
}

/**
 * Find a heredoc opener in one line, ignoring `<<` inside quotes and arithmetic.
 *
 * `echo "a << b"` is an echo of four characters, not the start of a heredoc.
 * Taking it as one blanks the following line and hides a real block.
 *
 * `x=$((1<<n))` is a bit shift, not a heredoc, and treating it as one would
 * blank the line after it — which is how `x=$((1<<n))` followed by `sleep 300`
 * used to slip through.
 *
 * @param {string} line
 * @returns {string} the delimiter, or an empty string when the line opens none.
 */
function heredocTerminator(line) {
    let quote = '';
    // `$((1<<n))` and `(( x = 1<<3 ))` shift bits; that `<<` opens no heredoc.
    let arithmetic = 0;
    for (let i = 0; i < line.length; i += 1) {
        const char = line[i];
        if (quote !== '') {
            if (char === quote) quote = '';
            continue;
        }
        if (char === '"' || char === "'") {
            quote = char;
            continue;
        }
        if (char === '(' && line[i + 1] === '(') {
            arithmetic += 1;
            i += 1;
            continue;
        }
        if (arithmetic > 0 && char === ')' && line[i + 1] === ')') {
            arithmetic -= 1;
            i += 1;
            continue;
        }
        if (char !== '<' || line[i + 1] !== '<') continue;
        if (arithmetic > 0) continue;
        const match = /^<<-?\s*(?:'([^']*)'|"([^"]*)"|([A-Za-z_][A-Za-z0-9_]*))/u.exec(line.slice(i));
        if (match !== null) return match[1] ?? match[2] ?? match[3] ?? '';
    }
    return '';
}

/**
 * Remove quoted text so `echo "sleep 240"` is not read as a sleep call.
 *
 * A quote only opens a passage when a matching quote follows it. Taking a lone
 * apostrophe as an opening quote — `git commit -m don't` — would blank out the
 * rest of the line and hide a real block, so an unpaired quote stays literal
 * text and the tail keeps being analyzed.
 *
 * The passage is replaced with one placeholder word rather than a single space,
 * so a quoted argument still counts as one word: in `for m in "" "-M:8G"; do …
 * done` the list length decides how many times the body runs, and collapsing the
 * quotes to nothing would read the loop as a single pass.
 *
 * @param {string} command
 * @returns {string}
 */
function stripQuoted(command) {
    let out = '';
    let i = 0;
    while (i < command.length) {
        const char = command[i];
        if (char === '"' || char === "'") {
            const closing = command.indexOf(char, i + 1);
            if (closing < 0) {
                out += char;
                i += 1;
                continue;
            }
            out += ' quoted ';
            i = closing + 1;
            continue;
        }
        out += char;
        i += 1;
    }
    return out;
}

/**
 * Remove descriptor redirections so `2>&1` is not mistaken for a background `&`.
 *
 * @param {string} text - quote-stripped command line.
 * @returns {string}
 */
function dropRedirections(text) {
    return text
        .replace(/\d*>&\d*/gu, ' ')
        .replace(/&>>?/gu, ' ')
        .replace(/<\d*&/gu, ' ');
}

/**
 * Split a command line into its simple-command segments, so per-command checks
 * do not run across `&&`, `||`, `;`, `|`, `&`, or line breaks. A lone `\r`
 * separates commands too: old Mac and some Windows-produced scripts use it.
 *
 * A segment ended by a bare `&` was backgrounded: the shell returns at once, so
 * its delay costs nothing and it must not be refused.
 *
 * @param {string} text - quote-stripped command line.
 * @returns {{ text: string, background: boolean }[]}
 */
function segments(text) {
    const parts = text.split(/(&&|\|\||[;|\r\n]|&)/u);
    const out = [];
    for (let i = 0; i < parts.length; i += 2) {
        const body = (parts[i] ?? '').trim();
        if (body === '') continue;
        out.push({ text: body, background: parts[i + 1] === '&' });
    }
    return out;
}

/**
 * Drop comment text: PowerShell `<# … #>` blocks and every `#` that starts a
 * word, to the end of its line.
 *
 * Comments are not commands, so no pass may read them. The per-segment pass
 * never mistook `# sleep 300` for a sleep — `#` is the command word there — but
 * the whole-text passes (`Start-Sleep`, `.WaitForExit()`, the loop match) run
 * before segmenting and used to read a commented-out call as a real one:
 * `Get-Date # Start-Sleep 300` was refused. Stripping here, once, in
 * {@link prepare}, is what keeps all three whole-text passes honest.
 *
 * A `#` only opens a comment at the start of a word — after whitespace, at the
 * start of a line, or after a separator — so `a#b` and a `#` glued to an
 * argument stay literal. Quoted passages are already replaced by the single
 * word `quoted` when this runs, and heredoc and here-string bodies are already
 * blanked, so neither can lose a command to this pass.
 *
 * @param {string} text - quote-stripped command text.
 * @returns {string} the text with every comment removed.
 */
function dropComments(text) {
    return text
        .replace(/<#[\s\S]*?#>/gu, ' ')
        .replace(/(^|[\s;&|({])#[^\n]*/gu, '$1');
}
