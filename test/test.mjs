/**
 * Test suite for dsh-sleep-guard.
 *
 * Runs entirely in-process: no real delay is ever executed, because the guard
 * would refuse its own test command. Detector cases call findBlocking(); guard
 * cases call apply() with a stub context whose `tools.guard` records the guard.
 *
 * Exit code: 0 = all pass, 1 = at least one failure.
 */

import { performance } from 'node:perf_hooks';
import { findBlocking, findInteractive, apply, name, PROMPT_MAX_CHARS, guidanceFor } from '../index.js';
import { KINDS } from '../src/rules/shared.js';

/** Interactive cases: category, command line, expected verdict. */
const INTERACTIVE = [
    // A prompt has no end and cannot be answered by the harness.
    ['sudo', 'sudo apt-get install -y foo', 'BLOCK'],
    ['sudo', 'sudo -n apt-get update', 'ALLOW'],
    ['sudo', 'sudo --version', 'ALLOW'],
    ['ssh', 'ssh host uptime', 'BLOCK'],
    ['ssh', 'ssh -o BatchMode=yes host uptime', 'ALLOW'],
    ['ssh', 'ssh -oBatchMode=yes host uptime', 'ALLOW'],
    ['ssh', 'ssh -T git@github.com', 'ALLOW'],
    // `-o` alone removes nothing: only `BatchMode=yes` turns the prompt off, so
    // any other setting still waits for a password or a host-key answer.
    ['ssh', 'ssh -o ConnectTimeout=5 host', 'BLOCK'],
    ['ssh', 'ssh -o StrictHostKeyChecking=no host', 'BLOCK'],
    ['ssh', 'ssh -oBatchMode=no host', 'BLOCK'],
    ['ssh', 'scp file host:/tmp', 'BLOCK'],
    ['ssh', 'scp -o BatchMode=yes a b', 'ALLOW'],
    ['ssh', 'sftp host', 'BLOCK'],
    ['ssh', 'sftp -o BatchMode=yes host', 'ALLOW'],
    // A wrapper that only passes the terminal through does not hide the prompt:
    // `nohup sudo …` still asks for a password.
    ['sudo', 'nohup sudo apt update', 'BLOCK'],
    ['sudo', 'time sudo apt update', 'BLOCK'],
    ['sudo', 'nice -n 10 sudo apt update', 'BLOCK'],
    ['sudo', 'command sudo apt update', 'BLOCK'],
    ['sudo', 'exec sudo apt update', 'BLOCK'],
    ['sudo', 'nohup sudo -n apt update', 'ALLOW'],
    // `env` only passes the terminal along, and `sudo -n` declared it will not
    // prompt — so the command behind them is the one that waits.
    ['ssh', 'env ssh host uptime', 'BLOCK'],
    ['ssh', 'env FOO=1 ssh host uptime', 'BLOCK'],
    ['ssh', 'env -i ssh host uptime', 'BLOCK'],
    ['ssh', 'env -u HOME ssh host uptime', 'BLOCK'],
    ['ssh', 'nohup env ssh host uptime', 'BLOCK'],
    ['ssh', 'time env ssh host uptime', 'BLOCK'],
    ['ssh', 'nice -n 10 env ssh host', 'BLOCK'],
    ['sudo', 'env sudo apt update', 'BLOCK'],
    ['sudo', 'env -i sudo apt update', 'BLOCK'],
    ['editor', 'env vim notes.txt', 'BLOCK'],
    ['repl', 'env psql mydb', 'BLOCK'],
    ['repl', 'env node', 'BLOCK'],
    ['ssh', 'sudo -n ssh host uptime', 'BLOCK'],
    ['editor', 'sudo -n vim notes.txt', 'BLOCK'],
    ['repl', 'sudo -n psql mydb', 'BLOCK'],
    ['container', 'sudo -n docker run -it ubuntu bash', 'BLOCK'],
    ['pager', 'sudo -n less x', 'BLOCK'],
    // `env` running ordinary work, and a `sudo -n` running ordinary work, are fine.
    ['other', 'env make', 'ALLOW'],
    ['other', 'env FOO=1 make', 'ALLOW'],
    ['other', 'sudo -n apt-get update', 'ALLOW'],
    ['other', 'sudo -n make', 'ALLOW'],
    // `env -S` splits its own argument into a command, so the text after it is
    // still read as a command word rather than skipped.
    ['other', 'env -S "ls"', 'ALLOW'],
    ['editor', 'nohup vim notes.txt', 'BLOCK'],
    ['ssh', 'time ssh host uptime', 'BLOCK'],
    // The wrappers themselves are not interactive when they run ordinary work.
    ['other', 'nohup make', 'ALLOW'],
    ['other', 'time ls', 'ALLOW'],
    ['other', 'nice -n 10 make', 'ALLOW'],
    ['other', 'stdbuf -oL node app.mjs', 'ALLOW'],
    ['other', 'command -v sleep', 'ALLOW'],
    ['pager', 'less app.log', 'BLOCK'],
    ['pager', 'less -F app.log', 'ALLOW'],
    ['pager', 'man ls', 'BLOCK'],
    // `-P cat` sends the page to a program instead of a pager, so it returns.
    ['pager', 'man -P cat ls', 'ALLOW'],
    ['pager', 'man --pager=cat ls', 'ALLOW'],
    ['pager', 'man --pager=less ls', 'BLOCK'],
    ['editor', 'vim notes.txt', 'BLOCK'],
    ['editor', 'vi notes.txt', 'BLOCK'],
    ['editor', 'nano notes.txt', 'BLOCK'],
    ['editor', 'emacs --batch -l x.el', 'ALLOW'],
    ['monitor', 'top', 'BLOCK'],
    ['monitor', 'top -b -n 1', 'ALLOW'],
    // A REPL reads stdin forever; the one-shot forms do not.
    ['repl', 'python', 'BLOCK'],
    ['repl', 'python3', 'BLOCK'],
    ['repl', 'python -c "print(1)"', 'ALLOW'],
    ['repl', 'python -m json.tool x.json', 'ALLOW'],
    ['repl', 'node', 'BLOCK'],
    ['repl', 'node -e "console.log(1)"', 'ALLOW'],
    ['repl', 'psql mydb', 'BLOCK'],
    ['repl', 'psql -c "select 1" mydb', 'ALLOW'],
    // Confirmation flags.
    ['confirm', 'rm -i file.txt', 'BLOCK'],
    ['confirm', 'cp -i a b', 'BLOCK'],
    ['confirm', 'rm file.txt', 'ALLOW'],
    ['confirm', 'rm -rf build', 'ALLOW'],
    // A container given the terminal.
    ['container', 'docker run -it ubuntu bash', 'BLOCK'],
    ['container', 'docker exec -it box sh', 'BLOCK'],
    ['container', 'docker run -d nginx', 'ALLOW'],
    ['container', 'docker exec box ls', 'ALLOW'],
    // Ordinary commands and quoted text are untouched.
    ['other', 'git status', 'ALLOW'],
    ['other', 'echo "sudo vim file"', 'ALLOW'],
    ['other', 'cd /tmp && vim notes.txt', 'BLOCK'],
    // Prompts that are not command words: cmdlets, console reads, pagers.
    ['prompt', 'Read-Host "Name"', 'BLOCK'],
    ['prompt', 'Get-Credential', 'BLOCK'],
    ['prompt', 'Enter-PSSession box', 'BLOCK'],
    ['prompt', 'ftp host', 'BLOCK'],
    ['prompt', 'ftp -s:cmds.txt host', 'ALLOW'],
    ['prompt', 'telnet host 23', 'BLOCK'],
    ['prompt', 'pause', 'BLOCK'],
    ['prompt', 'more.com app.log', 'BLOCK'],
    ['prompt', 'dir | Out-Host -Paging', 'BLOCK'],
    ['prompt', '[Console]::ReadLine()', 'BLOCK'],
    ['prompt', '[System.Console]::ReadKey()', 'BLOCK'],
    // A shell asked to stay open after its command.
    ['shell', 'bash -i', 'BLOCK'],
    ['shell', 'bash -i script.sh', 'BLOCK'],
    ['shell', 'bash -i /tmp/x.sh', 'BLOCK'],
    ['shell', 'bash -ic "echo hi"', 'BLOCK'],
    ['shell', 'pwsh -NoExit -Command "Get-Date"', 'BLOCK'],
    ['shell', 'pwsh -NoExit -File x.ps1', 'BLOCK'],
    ['shell', 'pwsh -NoExit -File /tmp/x.ps1', 'BLOCK'],
    ['shell', 'cmd /k dir', 'BLOCK'],
    ['shell', 'cmd /q /k dir', 'BLOCK'],
    // The flags after the script name belong to the script, not to the shell.
    // An absolute path is a script name too, not an option.
    ['other', 'bash install.sh -i', 'ALLOW'],
    ['other', 'bash deploy.sh -i --fast', 'ALLOW'],
    ['other', 'bash /tmp/install.sh -i', 'ALLOW'],
    ['other', 'bash /c/Users/u/install.sh -i', 'ALLOW'],
    ['other', 'pwsh -File build.ps1 -NoExit', 'ALLOW'],
    ['other', 'pwsh -File /tmp/build.ps1 -NoExit', 'ALLOW'],
    ['other', 'fish run.fish -i', 'ALLOW'],
    ['other', 'fish /usr/local/bin/run.fish -i', 'ALLOW'],
    // Batch forms stay allowed.
    ['other', 'bash -c "echo hi"', 'ALLOW'],
    ['other', 'bash script.sh', 'ALLOW'],
    ['other', 'pwsh -NoProfile -Command "Get-Date"', 'ALLOW'],
    ['other', 'cmd /c dir', 'ALLOW'],
    ['other', 'echo "[Console]::ReadLine()"', 'ALLOW'],
];

/** Detector cases: category, command line, expected verdict. */
const DETECT = [
    // --- sleep, POSIX threshold and units ---
    ['sleep', 'sleep 19', 'ALLOW'],
    ['sleep', 'sleep 20', 'BLOCK'],
    ['sleep', 'sleep 19.9', 'ALLOW'],
    ['sleep', 'sleep 0.5', 'ALLOW'],
    ['sleep', 'sleep 60', 'BLOCK'],
    ['sleep', 'sleep 300', 'BLOCK'],
    ['sleep', 'sleep 20s', 'BLOCK'],
    ['sleep', 'sleep 2m', 'BLOCK'],
    ['sleep', 'sleep 1h', 'BLOCK'],
    ['sleep', 'sleep 1d', 'BLOCK'],
    ['sleep', 'sleep 3600', 'BLOCK'],
    ['sleep', 'sleep 99999', 'BLOCK'],
    ['sleep', 'sleep 1.5e3', 'BLOCK'],
    ['sleep', 'sleep 1e1', 'ALLOW'],
    ['sleep', 'sleep abc', 'ALLOW'],
    ['sleep', 'sleep', 'ALLOW'],
    ['sleep', 'sleep.exe 300', 'BLOCK'],
    ['sleep', 'sleep 300 2>&1', 'BLOCK'],

    // --- absolute and relative paths must resolve to the same command ---
    ['path', '/usr/bin/sleep 300', 'BLOCK'],
    ['path', '/bin/sleep 300', 'BLOCK'],
    ['path', './sleep 300', 'BLOCK'],
    ['path', '../bin/sleep 300', 'BLOCK'],
    ['path', 'C:/Windows/System32/PING.EXE example.com', 'BLOCK', 'linux'],
    ['path', '/usr/bin/tail -f app.log', 'BLOCK'],
    ['path', '/usr/bin/tail -n 20 app.log', 'ALLOW'],
    ['path', '/usr/bin/sleep 5', 'ALLOW'],

    // --- segmentation and wrappers ---
    ['structure', 'ls; sleep 60', 'BLOCK'],
    ['structure', 'ls && sleep 60', 'BLOCK'],
    ['structure', 'ls || sleep 60', 'BLOCK'],
    ['structure', 'sleep 60 | cat', 'BLOCK'],
    ['structure', 'sudo sleep 300', 'BLOCK'],
    ['structure', 'FOO=1 sleep 300', 'BLOCK'],
    ['structure', 'env A=b sleep 300', 'BLOCK'],
    ['structure', 'nohup sleep 300', 'BLOCK'],
    ['structure', 'time sleep 300', 'BLOCK'],
    ['structure', 'ls\ntail -f x.log', 'BLOCK'],
    // every line-break form separates commands, including a lone carriage return
    ['structure', 'ls\r\ntail -f x.log', 'BLOCK'],
    ['structure', 'ls\rtail -f x.log', 'BLOCK'],
    ['structure', 'ls\r', 'ALLOW'],
    // wrappers carry options of their own
    ['wrapper', 'sudo -u root sleep 300', 'BLOCK'],
    ['wrapper', 'sudo -E sleep 300', 'BLOCK'],
    ['wrapper', 'sudo -- sleep 300', 'BLOCK'],
    ['wrapper', 'sudo -u root -E sleep 300', 'BLOCK'],
    ['wrapper', 'time -p sleep 300', 'BLOCK'],
    ['wrapper', 'nice -n 10 sleep 300', 'BLOCK'],
    ['wrapper', 'stdbuf -oL sleep 300', 'BLOCK'],
    ['wrapper', 'env -i sleep 300', 'BLOCK'],
    ['wrapper', 'env -u HOME sleep 300', 'BLOCK'],
    ['wrapper', 'busybox sleep 300', 'BLOCK'],
    // `command -v sleep` only prints a path
    ['wrapper', 'command -v sleep', 'ALLOW'],
    ['wrapper', 'command -v tail', 'ALLOW'],
    // runners
    ['wrapper', 'npx vite', 'BLOCK'],
    ['wrapper', 'npx --yes vite', 'BLOCK'],
    ['wrapper', 'npx webpack serve', 'BLOCK'],
    ['wrapper', 'bunx nodemon app.js', 'BLOCK'],
    ['wrapper', 'pnpm dlx vite', 'BLOCK'],
    ['wrapper', 'yarn exec vite', 'BLOCK'],
    ['wrapper', 'npx tsc --noEmit', 'ALLOW'],
    ['wrapper', 'pnpm dlx serve dist', 'ALLOW'],
    // backgrounded work returns at once
    ['background', 'sleep 300 &', 'ALLOW'],
    ['background', 'sleep 300&', 'ALLOW'],
    ['background', 'npm start &', 'ALLOW'],
    ['background', 'nohup npm start > out.log 2>&1 &', 'ALLOW'],
    ['background', 'tail -f x & echo ok', 'ALLOW'],
    ['background', 'sleep 300 & sleep 300', 'BLOCK'],
    ['background', 'sleep 300 2>&1', 'BLOCK'],

    // --- tail ---
    ['tail', 'tail -f app.log', 'BLOCK'],
    ['tail', 'tail -F app.log', 'BLOCK'],
    ['tail', 'tail --follow app.log', 'BLOCK'],
    ['tail', 'tail --follow=name app.log', 'BLOCK'],
    ['tail', 'tail -n 20 app.log', 'ALLOW'],
    ['tail', 'tail -100 app.log', 'ALLOW'],
    ['tail', 'tail app.log', 'ALLOW'],

    // --- watch ---
    ['watch', 'watch -n 1 date', 'BLOCK'],
    ['watch', 'watch date', 'BLOCK'],
    ['watch', 'watch --version', 'ALLOW'],
    ['watch', 'watch -h', 'ALLOW'],

    // --- process waits ---
    // `Start-Process -Wait` holds the turn as long as the process runs, which
    // for a hung process is forever. The family was invisible before: the
    // reported shape was a build followed by a `-Wait` run, all on one line.
    ['procwait', 'Start-Process x -Wait', 'BLOCK'],
    ['procwait', 'Start-Process ".\\MemStress.exe" -ArgumentList @(\'--test\') -NoNewWindow -Wait -PassThru', 'BLOCK'],
    ['procwait', 'Wait-Process -Id 1', 'BLOCK'],
    ['procwait', 'Wait-Job $job', 'BLOCK'],
    ['procwait', '$p.WaitForExit()', 'BLOCK'],
    ['procwait', 'cd src; dotnet build x.csproj; $p = Start-Process app -Wait; Get-Content log', 'BLOCK'],
    // Bounded forms end on their own — but only if the bound is short. The flag
    // alone is not a bound: `-Timeout 600` is ten minutes of a frozen turn, the
    // same hold as `sleep 600`, so the value is compared with the threshold and
    // the three cases below changed from ALLOW when that rule landed (P1-4).
    ['procwait', 'Wait-Process -Id $p.Id -Timeout 60', 'BLOCK'],
    ['procwait', 'Wait-Process -Timeout:30', 'BLOCK'],
    ['procwait', '$proc.WaitForExit(30000)', 'BLOCK'],
    ['procwait', 'Wait-Process -Timeout 600', 'BLOCK'],
    ['procwait', '$p.WaitForExit(600000)', 'BLOCK'],
    ['procwait', 'Start-Process x -Wait -Timeout:600', 'BLOCK'],
    ['procwait', 'Wait-Process -Timeout 5', 'ALLOW'],
    ['procwait', '$proc.WaitForExit(5000)', 'ALLOW'],
    // A timeout held in a variable is not evaluated: fail open, as with `sleep $t`.
    ['procwait', '$proc.WaitForExit($ms)', 'ALLOW'],
    ['procwait', 'Start-Process x -NoNewWindow -PassThru', 'ALLOW'],
    // Comments, quoted text and word prefixes are not the cmdlet.
    ['procwait', '# Wait-Process waits forever', 'ALLOW'],
    ['procwait', 'echo "Start-Process -Wait"', 'ALLOW'],
    ['procwait', 'git wait-fix', 'ALLOW'],
    ['procwait', 'Get-Process | Select-Object -First 5', 'ALLOW'],

    // --- ping ---
    // A bare `ping` is bounded on Windows (four echoes, ~3 s) but not on
    // MSYS/Linux, so the platform is passed explicitly to keep CI deterministic
    // on both runners.
    ['ping', 'ping example.com', 'BLOCK', 'linux'],
    ['ping', 'ping 127.0.0.1', 'BLOCK', 'linux'],
    ['ping', 'ping -t example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -c 4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping -c4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping -n 4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping -n4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping --count 4 example.com', 'ALLOW', 'linux'],
    // -w is a per-reply timeout, never a count: the ping still never ends.
    ['ping', 'ping -w 1000 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -l 64 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -a example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -n 4 -w 1000 example.com', 'ALLOW', 'linux'],
    // A bare -n with no number is Linux "numeric output", not a count.
    ['ping', 'ping -n example.com', 'BLOCK', 'linux'],
    ['ping', 'ping6 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping6 -c 4 example.com', 'ALLOW', 'linux'],
    // Windows: only -t runs until interrupted; the rest returns on its own.
    ['ping', 'ping example.com', 'ALLOW', 'win32'],
    ['ping', 'ping 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -l 64 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -w 1000 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -n 4 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -t 127.0.0.1', 'BLOCK', 'win32'],
    // Help and version print and return on both: the one real false refusal
    // found in the historical command corpus.
    ['ping', 'ping -h', 'ALLOW', 'linux'],
    ['ping', 'ping -h', 'ALLOW', 'win32'],
    ['ping', 'ping --help', 'ALLOW', 'win32'],
    ['ping', 'ping -V', 'ALLOW', 'win32'],
    ['ping', 'ping --version', 'ALLOW', 'linux'],
    // A count bounds the run but does not make it short: one echo a second, so
    // `ping -n 600` is ten minutes of foreground. The number is read (P1-4).
    ['ping', 'ping -n 600 127.0.0.1', 'BLOCK', 'win32'],
    ['ping', 'ping -c 600 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -n 20 127.0.0.1', 'BLOCK', 'win32'],
    ['ping', 'ping -n 19 127.0.0.1', 'ALLOW', 'win32'],

    // --- `timeout`: a Windows pause and a POSIX ceiling, both measured ---
    // `timeout /t 300` sleeps for five minutes; `timeout 300 cmd` holds the
    // foreground for up to five minutes. Both were read as "bounded" before.
    ['timeout', 'timeout /t 300', 'BLOCK'],
    ['timeout', 'timeout /t:300 /nobreak', 'BLOCK'],
    ['timeout', 'timeout /t 5', 'ALLOW'],
    ['timeout', 'timeout 300 npm test', 'BLOCK'],
    ['timeout', 'timeout 10 curl -s x', 'ALLOW'],
    ['timeout', 'timeout --help', 'ALLOW'],

    // --- follow-mode log readers ---
    ['logs', 'journalctl -f', 'BLOCK'],
    ['logs', 'journalctl --follow', 'BLOCK'],
    ['logs', 'journalctl -n 100', 'ALLOW'],
    ['logs', 'docker logs -f web', 'BLOCK'],
    ['logs', 'docker logs --follow web', 'BLOCK'],
    ['logs', 'docker logs web', 'ALLOW'],
    ['logs', 'docker compose logs -f', 'BLOCK'],
    ['logs', 'docker compose logs --follow web', 'BLOCK'],
    ['logs', 'docker compose logs', 'ALLOW'],
    // compose global options shift the verb, but `logs` is still there
    ['logs', 'docker compose -f docker-compose.yml logs -f api', 'BLOCK'],
    ['logs', 'docker compose --file docker-compose.yml logs -f', 'BLOCK'],
    ['logs', 'docker compose -p myproj logs -f', 'BLOCK'],
    ['logs', 'docker compose -f docker-compose.yml logs', 'ALLOW'],
    ['logs', 'docker-compose logs -f', 'BLOCK'],
    ['logs', 'kubectl logs -f pod/web', 'BLOCK'],
    ['logs', 'kubectl logs --follow pod/web', 'BLOCK'],
    ['logs', 'kubectl logs pod/web', 'ALLOW'],
    ['logs', 'kubectl -n prod logs -f pod/web', 'BLOCK'],

    // --- dev servers ---
    ['server', 'npm start', 'BLOCK'],
    ['server', 'npm run dev', 'BLOCK'],
    ['server', 'npm run serve', 'BLOCK'],
    ['server', 'npm run watch', 'BLOCK'],
    ['server', 'pnpm run dev', 'BLOCK'],
    ['server', 'pnpm dev', 'BLOCK'],
    ['server', 'yarn start', 'BLOCK'],
    ['server', 'yarn dev', 'BLOCK'],
    ['server', 'bun dev', 'BLOCK'],
    ['server', 'npm test', 'ALLOW'],
    ['server', 'npm run build', 'ALLOW'],
    ['server', 'npm install', 'ALLOW'],
    ['server', 'npm ci', 'ALLOW'],
    ['server', 'yarn --version', 'ALLOW'],
    ['server', 'vite', 'BLOCK'],
    ['server', 'vite preview', 'BLOCK'],
    ['server', 'vite --host', 'BLOCK'],
    ['server', 'vite build', 'ALLOW'],
    ['server', 'vite build --mode production', 'ALLOW'],
    ['server', 'vite optimize', 'ALLOW'],
    ['server', 'vite --version', 'ALLOW'],
    ['server', 'nodemon app.js', 'BLOCK'],
    ['server', 'nodemon --version', 'ALLOW'],
    ['server', 'nodemon --help', 'ALLOW'],
    ['server', 'webpack serve', 'BLOCK'],
    ['server', 'webpack --mode production', 'ALLOW'],

    // --- PowerShell ---
    ['powershell', 'Start-Sleep -Seconds 60', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds 19', 'ALLOW'],
    ['powershell', 'Start-Sleep -Milliseconds 30000', 'BLOCK'],
    ['powershell', 'Start-Sleep -Milliseconds 5000', 'ALLOW'],
    ['powershell', 'Start-Sleep 30', 'BLOCK'],
    ['powershell', 'Start-Sleep 5', 'ALLOW'],
    ['powershell', 'Start-Sleep -s 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -S 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -sec 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -m 30000', 'BLOCK'],
    ['powershell', 'Start-Sleep -m 5000', 'ALLOW'],
    ['powershell', 'Start-Sleep -Seconds:30', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds $t', 'ALLOW'],
    ['powershell', 'Sleep 30', 'BLOCK'],
    ['powershell', 'ls; Start-Sleep -Seconds 30', 'BLOCK'],
    ['powershell', 'Write-Host hi; Start-Sleep -Seconds 30; Write-Host done', 'BLOCK'],
    ['powershell', 'Get-Process | Start-Sleep 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds 30 -Verbose', 'BLOCK'],

    // --- PowerShell assignment prefixes ---
    // `$out = sleep 300` still runs sleep; splitting on whitespace left `$out` as the
    // command word, so the assignment hid the delay entirely.
    ['powershell', '$out = sleep 300', 'BLOCK'],
    ['powershell', '$out = sleep 300 2>&1 | Out-String', 'BLOCK'],
    ['powershell', '$out=sleep 300', 'BLOCK'],
    ['powershell', '$null = sleep 300', 'BLOCK'],
    ['powershell', '$a.b = sleep 300', 'BLOCK'],
    ['powershell', '$env:X = sleep 300', 'BLOCK'],
    ['powershell', '$script:x = sleep 300', 'BLOCK'],
    ['powershell', '$out=Start-Sleep -Seconds 30', 'BLOCK'],
    ['powershell', '$x = sleep 300; Write-Host hi', 'BLOCK'],
    ['powershell', '$a = $b = sleep 300', 'BLOCK'],
    ['powershell', '$log = tail -f app.log', 'BLOCK'],
    // Assigning a value, or reading a variable, runs nothing that blocks.
    ['powershell', '$out = 5', 'ALLOW'],
    ['powershell', '$x = "hello world"', 'ALLOW'],
    ['powershell', 'Write-Host $out', 'ALLOW'],
    ['powershell', '$out = git status', 'ALLOW'],
    ['powershell', '$out = 5 -eq 5', 'ALLOW'],
    ['powershell', '$out = $(Get-Date)', 'ALLOW'],
    ['powershell', '$t = 30; Start-Sleep -Seconds $t', 'ALLOW'],

    // --- quoting must not create false positives ---
    ['quoting', 'echo "sleep 240"', 'ALLOW'],
    ['quoting', "echo 'tail -f x'", 'ALLOW'],
    ['quoting', 'git commit -m "sleep 300 fix"', 'ALLOW'],
    ['quoting', 'grep "npm start" package.json', 'ALLOW'],

    // --- a command line an interpreter is asked to run ---
    // The quoted argument is removed before the rules read the command, so
    // `pwsh -Command "Start-Sleep -Seconds 300"` was an interpreter call with no
    // delay in it. The inner text is read as its own command line (P1-5).
    ['interpreter', 'pwsh -Command "Start-Sleep -Seconds 300"', 'BLOCK'],
    ['interpreter', 'pwsh -Command "sleep 300"', 'BLOCK'],
    ['interpreter', 'powershell -NoProfile -Command "Start-Sleep -Seconds 300"', 'BLOCK'],
    ['interpreter', 'cmd /c timeout /t 300', 'BLOCK'],
    ['interpreter', 'cmd.exe /c "timeout /t 300"', 'BLOCK'],
    ['interpreter', 'bash -c "sleep 300"', 'BLOCK'],
    ['interpreter', 'bash -lc "sleep 300"', 'BLOCK'],
    ['interpreter', "sh -c 'sleep 300'", 'BLOCK'],
    ['interpreter', 'node -e "setTimeout(()=>{},300000)"', 'BLOCK'],
    ['interpreter', 'node --eval "setTimeout(()=>{}, 300000)"', 'BLOCK'],
    ['interpreter', 'node -e "await new Promise(r => setTimeout(r, 590000))"', 'BLOCK'],
    ['interpreter', 'python -c "import time; time.sleep(300)"', 'BLOCK'],
    ['interpreter', 'python3 -c "import time; time.sleep(30)"', 'BLOCK'],
    ['interpreter', 'node -e "while(true){ }"', 'BLOCK'],
    ['interpreter', 'python -c "while True: pass"', 'BLOCK'],
    // Ordinary programs, short sleeps, and text that merely looks like a call.
    ['interpreter', 'node -e "console.log(1)"', 'ALLOW'],
    ['interpreter', 'node -e "setTimeout(()=>{}, 5000)"', 'ALLOW'],
    ['interpreter', 'python -c "print(1)"', 'ALLOW'],
    ['interpreter', 'python -c "import time; time.sleep(5)"', 'ALLOW'],
    ['interpreter', 'pwsh -Command "Get-Date"', 'ALLOW'],
    ['interpreter', 'bash -c "ls -la"', 'ALLOW'],
    ['interpreter', 'cmd /c dir', 'ALLOW'],
    // `-c` is only a command flag on an interpreter, and only when the word is
    // not inside a quote: a commit message is text.
    ['interpreter', 'python -m pytest', 'ALLOW'],
    ['interpreter', 'node script.mjs', 'ALLOW'],
    ['interpreter', 'git commit -m "bash -c \'sleep 300\'"', 'ALLOW'],
    ['interpreter', 'grep -c "sleep 300" notes.txt', 'ALLOW'],
    // Every interpreter on the line is read, not just the first one.
    ['interpreter', 'sh -c "true"; bash -c "sleep 300"', 'BLOCK'],
    ['interpreter', 'node -e "console.log(1)"; node -e "setTimeout(()=>{},300000)"', 'BLOCK'],
    ['interpreter', 'cmd /c "dir"; pwsh -Command "Start-Sleep 300"', 'BLOCK'],
    // A quoted executable path still names the interpreter (Windows needs the
    // quotes when the path has a space).
    ['interpreter', '"C:\\Windows\\System32\\cmd.exe" /c timeout /t 300', 'BLOCK'],
    ['interpreter', '& "C:\\Program Files\\PowerShell\\7\\pwsh.exe" -Command "Start-Sleep 300"', 'BLOCK'],
    ['interpreter', '"C:\\Windows\\System32\\cmd.exe" /c dir', 'ALLOW'],
    // A comment is text, exactly as it is for every other rule.
    ['interpreter', '# bash -c "sleep 300"', 'ALLOW'],
    ['interpreter', 'echo hi # pwsh -Command "Start-Sleep 300"', 'ALLOW'],
    ['interpreter', 'npm test # was: node -e "setTimeout(()=>{},300000)"', 'ALLOW'],
    ['interpreter', 'ls # <# bash -c "sleep 300" #>', 'ALLOW'],
    // Heredoc and here-string bodies are file contents, not commands: writing a
    // script that itself runs a long sleep is not running one.
    ['interpreter', `cat > run.sh <<'EOF'\n#!/bin/bash\nbash -c "sleep 300"\nEOF`, 'ALLOW'],
    ['interpreter', `cat > notes.md <<'EOF'\nRun: node -e "setTimeout(()=>{},300000)"\nEOF`, 'ALLOW'],
    ['interpreter', `cat > t.txt <<'EOF'\npwsh -Command "Start-Sleep 300"\nEOF`, 'ALLOW'],
    ['interpreter', `$script = @'\nbash -c "sleep 300"\n'@`, 'ALLOW'],
    // ...but a call after the body is a command again.
    ['interpreter', `cat > a.sh <<'EOF'\nx\nEOF\nbash -c "sleep 300"`, 'BLOCK'],
    ['interpreter', 'echo "cmd /c nothing" # pwsh -Command "sleep 300"', 'ALLOW'],
    // Other flags may come first; the interpreter word still has to be there.
    ['interpreter', 'python -u -c "import time; time.sleep(300)"', 'BLOCK'],
    ['interpreter', 'python -3.9 -c "import time; time.sleep(300)"', 'BLOCK'],
    ['interpreter', 'node --input-type=module -e "setTimeout(()=>{},300000)"', 'BLOCK'],
    ['interpreter', 'bash -x -c "sleep 300"', 'BLOCK'],
    ['interpreter', 'powershell.exe -NoLogo -Command "Start-Sleep 300"', 'BLOCK'],
    ['interpreter', 'python -m pytest', 'ALLOW'],

    // --- an unpaired apostrophe must not swallow the rest of the line ---
    ['quoting', "echo it's && sleep 300", 'BLOCK'],
    ['quoting', "git commit -m don't care; sleep 300", 'BLOCK'],
    ['quoting', "echo don't; sleep 300", 'BLOCK'],
    ['quoting', "echo it's fine", 'ALLOW'],
    ['quoting', 'echo "unterminated; sleep 300', 'BLOCK'],

    // --- heredoc bodies are file contents, not commands ---
    ['heredoc', "cat > run.sh <<'EOF'\nsleep 300\nEOF", 'ALLOW'],
    ['heredoc', 'cat > run.sh <<EOF\nnpm start\nEOF', 'ALLOW'],
    ['heredoc', "cat > run.sh <<'EOF'\nsleep 300\nEOF\nsleep 300", 'BLOCK'],
    ['heredoc', "cat > a.txt <<'A'\nx\nA\ncat > b.txt <<'B'\ny\nB", 'ALLOW'],
    // `<<` inside quotes is not an opener: the next line is still a command
    ['heredoc', 'echo "a << b"\nsleep 300', 'BLOCK'],
    // an unterminated heredoc swallows what follows, so nothing after it runs
    ['heredoc', 'echo hi << x\nsleep 300', 'ALLOW'],
    // a bit shift is not a heredoc opener: the next line still runs
    ['heredoc', 'x=$((1<<n))\nsleep 300', 'BLOCK'],
    ['heredoc', '(( x = 1<<3 ))\nsleep 300', 'BLOCK'],
    ['heredoc', 'echo $((1<<n)); sleep 300', 'BLOCK'],
    ['heredoc', 'y=$((2<<3))\ntail -f log', 'BLOCK'],
    ['heredoc', 'x=$((1<<3))', 'ALLOW'],

    // --- foreground polling loops ---
    // A loop hides its delay from the per-segment check: `segments()` splits at the
    // `;` inside `do … done`, so the loop is matched on the whole text first.
    ['loop', 'for i in $(seq 1 40); do sleep 30; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 20); do sleep 30; if ! tasklist //FI x; then break; fi; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 30); do D=$(ls -td logs/*gui* | head -1); sleep 10; done', 'BLOCK'],
    ['loop', 'while true; do sleep 30; done', 'BLOCK'],
    ['loop', 'until grep -q DONE log; do sleep 60; done', 'BLOCK'],
    // Iterations come from the word list, so quoted arguments must still count as words.
    ['loop', 'for m in "" "-M:8G" "-M:20G"; do echo $m; sleep 9; done', 'BLOCK'],
    // Total hold decides: 30 passes of 10 s is five minutes even though no single
    // sleep crosses the 20 s threshold; 2 passes of 5 s stays under it.
    ['loop', 'for i in $(seq 1 2); do sleep 5; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 4); do sleep 10; done', 'BLOCK'],
    // A loop with no sleep in its body ends when the glob or the stream does.
    ['loop', 'for f in *.txt; do wc -l "$f"; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 100); do echo $i; done', 'ALLOW'],
    ['loop', 'while read -r line; do echo "$line"; done < file.txt', 'ALLOW'],
    ['loop', 'for m in "" "-M:8G" "-M:20G"; do echo $m; done', 'ALLOW'],
    // Below the threshold in total, and a body the guard cannot measure.
    ['loop', 'for i in $(seq 1 40); do sleep 0.2; done', 'ALLOW'],
    ['loop', 'for i in 1 2 3 4 5 6; do ./bench.exe --selftest; done', 'ALLOW'],
    // The sleep may be the condition: the check itself is the delay, and the
    // loop never ends because nothing changes between passes.
    ['loop', 'while sleep 60; do echo tick; done', 'BLOCK'],
    ['loop', 'until sleep 30; do x; done', 'BLOCK'],
    // `while true` has no exit path, so it is refused whatever the body holds —
    // a 5 s sleep per pass was allowed by a header regex anchored at the wrong
    // end and matched nothing.
    ['loop', 'while true; do sleep 5; done', 'BLOCK'],
    ['loop', 'while :; do sleep 5; done', 'BLOCK'],
    ['loop', 'while true; do echo x; done', 'BLOCK'],
    ['loop', 'while :; do echo x; done', 'BLOCK'],
    // A backgrounded sleep in the body returns at once, and is not the delay —
    // unless a `wait` joins it, in which case the pass blocks for the full sleep.
    // `while true` is refused whatever the body does, so the background case
    // is a `for` loop.
    ['loop', 'for i in $(seq 1 40); do sleep 30 & echo $i; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 40); do sleep 30 & wait; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 40); do sleep 5 & wait; done', 'BLOCK'],
    // Two loops in one command: the second `wait` is seen too (a global regex
    // reused through `test()` kept its lastIndex and missed it).
    ['loop', 'for i in $(seq 1 40); do sleep 5 & echo $i; done; for j in $(seq 1 40); do sleep 5 & wait; done', 'BLOCK'],
    ['loop', 'while true; do sleep 30 & done; wait', 'BLOCK'],
    // The body ends at the first `done`: a nested loop's sleep is the outer
    // loop's own when it follows the inner `done`.
    ['loop', 'for i in $(seq 1 40); do for f in a b; do echo $f; done; sleep 30; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 40); do if [ -f x ]; then break; fi; sleep 30; done', 'BLOCK'],
    // A commented-out loop is not a loop. The whole-text match runs before
    // segmentation, so without the comment pass a `# while true; …` line was
    // refused as a real one.
    ['loop', '# while true; do sleep 30; done\nls', 'ALLOW'],
    ['loop', '# for i in $(seq 1 40); do sleep 30; done\nls', 'ALLOW'],
    ['loop', '# polling loop below\nwhile true; do sleep 30; done', 'BLOCK'],
    // A trailing comment is not a command either, and the whole-text passes
    // (`Start-Sleep`, `.WaitForExit()`, the loop match) used to read it as one.
    ['loop', 'echo hi # while true; do sleep 1; done', 'ALLOW'],
    ['loop', 'echo hi # for i in 1 2; do sleep 30; done', 'ALLOW'],
    ['loop', 'Get-Date # Start-Sleep 300', 'ALLOW'],
    ['loop', 'git status # Start-Sleep -Seconds 300', 'ALLOW'],
    ['loop', 'Get-Process; # Start-Sleep 300', 'ALLOW'],
    ['loop', 'echo hi # $p.WaitForExit()', 'ALLOW'],
    ['loop', 'Write-Output hi\n# $p.WaitForExit()', 'ALLOW'],
    ['loop', '<# Start-Sleep 300 #>', 'ALLOW'],
    ['loop', 'Write-Output hi <# Start-Sleep 300 #> ; ls', 'ALLOW'],
    // A `#` glued to a word is not a comment opener.
    ['loop', 'echo a#b; sleep 300', 'BLOCK'],
    // A `#` opens a comment to the end of its line, so a call written after one
    // on the same line is commented out too.
    ['loop', 'echo hi # note; sleep 300', 'ALLOW'],
    ['loop', 'echo hi\nsleep 300', 'BLOCK'],

    // --- PowerShell brace loops ---
    // The POSIX pass only reads `for … do … done`. The brace form agents write
    // was invisible: one 8-second pass is under the threshold, so a 40-pass
    // poller (327 s in the session that prompted this) ran to completion.
    ['psloop', 'for($i=0;$i -lt 40;$i++){\n  Start-Sleep -Seconds 8\n  $st=Invoke-WebRequest "http://127.0.0.1:3644/x" -TimeoutSec 40\n  if($st){ break }\n}', 'BLOCK'],
    ['psloop', 'for($i=0;$i -lt 3;$i++){ Start-Sleep -Seconds 10 }', 'BLOCK'],
    ['psloop', 'for($i=0;$i -lt 3;$i++){ Get-Date }', 'ALLOW'],
    ['psloop', 'for($i=0;$i -le 2;$i++){ Start-Sleep 10 }', 'BLOCK'],
    ['psloop', 'for($i=0;$i -lt 40;$i++){ Start-Sleep -Seconds 1 }', 'BLOCK'],
    ['psloop', 'for($i=0;$i -lt 2;$i++){ Start-Sleep -Seconds 1 }', 'ALLOW'],
    ['psloop', 'while($true){ Start-Sleep -Seconds 1 }', 'BLOCK'],
    ['psloop', 'while ($true) { Get-Date }', 'BLOCK'],
    ['psloop', 'for(;;){ Start-Sleep 1 }', 'BLOCK'],
    ['psloop', 'while($i -lt 3){ Start-Sleep -Seconds 30; $i++ }', 'BLOCK'],
    ['psloop', '1..60 | ForEach-Object { Start-Sleep -Seconds 10 }', 'BLOCK'],
    ['psloop', '1..3 | % { Start-Sleep -Seconds 10 }', 'BLOCK'],
    ['psloop', 'foreach($x in 1..3){ Start-Sleep -Seconds 10 }', 'BLOCK'],
    ['psloop', 'foreach($x in @("a","b")){ Write-Host $x }', 'ALLOW'],
    ['psloop', 'do { Start-Sleep -Seconds 10 } while ($i -lt 3)', 'BLOCK'],
    ['psloop', 'do { Start-Sleep 30 } while ($true)', 'BLOCK'],
    // A detached script block does not hold the turn — in either direction.
    ['psloop', 'Start-Job { for($i=0;$i -lt 40;$i++){ Start-Sleep 8 } }', 'ALLOW'],
    ['psloop', 'Start-ThreadJob { while($true){ Start-Sleep 1 } }', 'ALLOW'],
    ['psloop', 'for($i=0;$i -lt 3;$i++){ Start-Job -ScriptBlock { Start-Sleep -Seconds 8 } }', 'ALLOW'],
    ['psloop', 'for($i=0;$i -lt 3;$i++){ Start-Job { Start-Sleep 8 }; Write-Host $i }', 'ALLOW'],
    // A sleep the loop itself waits on is still counted next to a job.
    ['psloop', 'for($i=0;$i -lt 3;$i++){ Start-Job { Start-Sleep 1 }; Start-Sleep -Seconds 10 }', 'BLOCK'],
    // The array subexpression and the counting-down form are as common as the
    // plain range and the counting-up one.
    ['psloop', '@(1..60) | ForEach-Object { Start-Sleep -Seconds 10 }', 'BLOCK'],
    ['psloop', '@(1..1) | ForEach-Object { Start-Sleep -Seconds 10 }', 'ALLOW'],
    ['psloop', 'for($i=40;$i -gt 0;$i--){ Start-Sleep -Seconds 8 }', 'BLOCK'],
    // No `Start-Sleep` in the body: a loop over files still returns.
    ['psloop', 'foreach($f in Get-ChildItem *.txt){ Get-Content $f }', 'ALLOW'],
    // A quoted body is a string, not a loop (the quoted text is removed first).
    ['psloop', 'Write-Host "for($i=0;$i -lt 40;$i++){ Start-Sleep 8 }"', 'ALLOW'],

    // --- a backgrounded command a later `wait` joins back into the foreground ---
    ['loop', 'sleep 300 & wait', 'BLOCK'],
    ['loop', 'npm start & wait', 'BLOCK'],
    ['loop', 'tail -f x.log & wait', 'BLOCK'],
    ['loop', 'sleep 300 & sleep 1 & wait', 'BLOCK'],
    // Without the join, `&` really does return at once.
    ['loop', 'sleep 300 &', 'ALLOW'],
    ['loop', 'sleep 300 & echo ok', 'ALLOW'],
    ['loop', 'sleep 300 & waitfor', 'ALLOW'],
    // Only a `wait` after the `&` can join it.
    ['loop', 'wait; sleep 300 &', 'ALLOW'],
    ['loop', 'echo wait; sleep 300 &', 'ALLOW'],
    ['loop', 'sleep 300 & echo wait', 'ALLOW'],

    // --- loop windows: a long header or body used to hide the sleep entirely ---
    ['loop', 'for i in ' + 'a'.repeat(400) + '; do sleep 60; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do echo ' + 'x'.repeat(3000) + '; sleep 60; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do sleep 60; echo $i', 'ALLOW'],

    // --- here-strings are source text, not commands ---
    ['heredoc', "$s = @'\nfor i in $(seq 1 40); do sleep 30; done\n'@\nWrite-Host $s", 'ALLOW'],
    ['heredoc', "$s = @'\nimport x from 'y';\nfor (const a of b) { c(a); }\n'@\nSet-Content f.mjs $s", 'ALLOW'],
    // A real loop after a closed here-string is still a command.
    ['heredoc', "$s = @'\nsleep 300\n'@\nfor i in $(seq 1 40); do sleep 30; done", 'BLOCK'],

    // --- interpreter arguments: positional commands and multi-line programs ---
    ['interpreter', 'iex "Start-Sleep 300"', 'BLOCK'],
    ['interpreter', "Invoke-Expression 'sleep 300'", 'BLOCK'],
    ['interpreter', "bash -c \"eval 'sleep 300'\"", 'BLOCK'],
    ['interpreter', "eval -- 'sleep 300'", 'BLOCK'],
    ['interpreter', "(iex 'sleep 300')", 'BLOCK'],
    ['interpreter', 'echo eval \'sleep 300\'', 'ALLOW'],
    ['interpreter', 'git commit -m "iex Start-Sleep 300"', 'ALLOW'],
    ['interpreter', 'node -e "eval(\'1\')"', 'ALLOW'],
    ['interpreter', 'cmd /d /c "timeout /t 300"', 'BLOCK'],
    ['interpreter', 'cmd /d /s /c "ping -n 600 127.0.0.1"', 'BLOCK'],
    ['interpreter', 'cmd /q /c "timeout /t 300"', 'BLOCK'],
    ['interpreter', 'cmd //c "timeout /t 300"', 'BLOCK'],
    ['interpreter', 'cmd /d "dir"', 'ALLOW'],
    ['interpreter', 'node -e "\nsetTimeout(()=>{},300000)"', 'BLOCK'],
    ['interpreter', 'node -e "console.log(1)\nsetTimeout(()=>{},300000)"', 'BLOCK'],
    ['interpreter', 'python -c "import time\ntime.sleep(300)"', 'BLOCK'],
    ['interpreter', 'pwsh -Command "x\nStart-Sleep 300"', 'BLOCK'],
    ['interpreter', 'bash -c "echo a\nsleep 300"', 'BLOCK'],
    ['interpreter', 'node --eval="setTimeout(()=>{},300000)"', 'BLOCK'],
    ['interpreter', 'node --eval="console.log(1)"', 'ALLOW'],

    // --- wrappers, launchers and container runtimes ---
    ['wrapper', 'docker exec c sleep 300', 'BLOCK'],
    ['wrapper', 'docker run --rm alpine sleep 300', 'BLOCK'],
    ['wrapper', 'docker run -e FOO=1 alpine sleep 300', 'BLOCK'],
    ['wrapper', 'docker exec -u root c sleep 300', 'BLOCK'],
    ['wrapper', 'docker run -d alpine sleep 300', 'ALLOW'],
    ['wrapper', 'docker run --detach alpine sleep 300', 'ALLOW'],
    ['wrapper', 'docker run --rm alpine echo hi', 'ALLOW'],
    ['wrapper', 'docker run --name foo -d alpine', 'ALLOW'],
    ['wrapper', 'docker compose -f box.yml exec svc sleep 300', 'BLOCK'],
    ['wrapper', 'docker compose up -d', 'ALLOW'],
    ['wrapper', 'kubectl exec pod -- sleep 300', 'BLOCK'],
    ['wrapper', 'kubectl exec -it pod -c main -- sleep 300', 'BLOCK'],
    ['wrapper', 'kubectl run mypod --image=nginx -- sleep 300', 'ALLOW'],
    ['wrapper', 'wsl sleep 300', 'BLOCK'],
    ['wrapper', 'wsl -- sleep 300', 'BLOCK'],
    ['wrapper', 'wsl -d Ubuntu sleep 300', 'BLOCK'],
    ['wrapper', 'wsl --list', 'ALLOW'],
    ['wrapper', 'npm exec -- sleep 300', 'BLOCK'],
    ['wrapper', 'pnpm dlx -- sleep 300', 'BLOCK'],
    ['wrapper', 'npm exec --yes -- sleep 300', 'BLOCK'],
    ['wrapper', '{ sleep 300; }', 'BLOCK'],
    ['wrapper', '( sleep 300 )', 'BLOCK'],
    ['wrapper', '(sleep 300)', 'BLOCK'],
    ['wrapper', '$(sleep 300)', 'BLOCK'],
    ['wrapper', '(sleep 300; echo x)', 'BLOCK'],
    ['wrapper', '(ls dir)', 'ALLOW'],
    ['wrapper', 'if true; then sleep 300; fi', 'BLOCK'],
    ['wrapper', 'for i in 1 2; do sleep 60; echo $i', 'ALLOW'],
    // A command substitution inside an assignment is a known boundary: the
    // assignment prefix keeps the opener away from the segment head.
    ['wrapper', 'x=$(sleep 300)', 'ALLOW'],
    // `Start-Job { … }` runs detached, so its body does not hold the turn; the
    // same policy the loop pass already applied.
    ['interpreter', "Start-Job { iex 'Start-Sleep 300' }", 'ALLOW'],
    ['interpreter', "Start-Job -ScriptBlock { Invoke-Expression 'Start-Sleep 300' }", 'ALLOW'],
    ['interpreter', "Start-Job { bash -c 'sleep 300' }", 'ALLOW'],
    // Joining the job back into the foreground is not background work.
    ['interpreter', 'Start-Job { bash -c "sleep 300" } | Receive-Job -Wait', 'BLOCK'],
    ['interpreter', 'Start-Job -ArgumentList (bash -c "sleep 300") -ScriptBlock { param($a) }', 'BLOCK'],
    // The whole-text Start-Sleep rule still sees inside a Start-Job block.
    ['interpreter', 'Start-Job { Start-Sleep 300 }', 'BLOCK'],
    ['interpreter', "& { iex 'sleep 300' }", 'BLOCK'],
    ['interpreter', "if (1) { iex 'sleep 300' }", 'BLOCK'],

    // --- follow, transfer and timeout ceilings ---
    ['follow', 'Get-Content app.log -Wait', 'BLOCK'],
    ['follow', 'gc x -Wait', 'BLOCK'],
    ['follow', 'Get-Content x -Wait:$true', 'BLOCK'],
    ['follow', 'Get-Content x -Wait:$false', 'ALLOW'],
    ['follow', 'Get-Content x -Tail 20', 'ALLOW'],
    ['timeout', 'timeout -k 5 600 npm test', 'BLOCK'],
    ['timeout', 'timeout -s KILL 600 npm test', 'BLOCK'],
    ['timeout', 'timeout --kill-after=5 600 npm test', 'BLOCK'],
    ['timeout', 'timeout --help', 'ALLOW'],
    ['timeout', 'timeout 19 npm test', 'ALLOW'],
    ['transfer', 'curl --max-time 600 https://x', 'BLOCK'],
    ['transfer', 'curl --max-time=600 https://x', 'BLOCK'],
    ['transfer', 'curl -m 600 https://x', 'BLOCK'],
    ['transfer', 'curl --connect-timeout 5 https://x', 'ALLOW'],
    ['transfer', 'curl -T 600 https://x', 'ALLOW'],
    ['transfer', 'wget -T 600 https://x', 'BLOCK'],
    ['transfer', 'wget --timeout=600 https://x', 'BLOCK'],
    ['procwait', 'Wait-Event', 'BLOCK'],
    ['procwait', 'Wait-Event -Timeout 600', 'BLOCK'],
    ['procwait', 'Wait-Event -Timeout 5', 'ALLOW'],
    // `Receive-Job -Wait` joins a detached job back into the foreground.
    ['procwait', 'Receive-Job -Wait', 'BLOCK'],
    ['procwait', 'Receive-Job -Wait:$false', 'ALLOW'],
    ['procwait', 'Receive-Job', 'ALLOW'],

    // --- unrelated commands ---
    ['other', 'echo hi', 'ALLOW'],
    ['other', 'ls -la', 'ALLOW'],
    ['other', 'git status', 'ALLOW'],
    ['other', 'curl -s https://example.com', 'ALLOW'],
    ['other', 'cat app.log', 'ALLOW'],
    ['other', 'docker build -f Dockerfile .', 'ALLOW'],
    ['other', 'docker ps', 'ALLOW'],
    ['other', 'docker compose up -d', 'ALLOW'],
    ['other', 'kubectl get pods', 'ALLOW'],
    ['other', '', 'ALLOW'],
    ['other', null, 'ALLOW'],
];

/** Guard cases: the full apply() pipeline, including exemptions. */
const HANDLER = [
    ['deny', { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['deny', { name: 'pwsh', arguments: { command: 'tail -f x' } }, 'DENY'],
    ['deny', { name: 'bash', arguments: { command: 'npm run dev' } }, 'DENY'],
    ['deny', { name: 'pwsh', arguments: { command: 'Start-Sleep -Seconds 30' } }, 'DENY'],
    ['deny', { name: 'shell', arguments: { command: 'watch date' } }, 'DENY'],
    ['deny', { name: 'pwsh', arguments: { command: '/usr/bin/sleep 300' } }, 'DENY'],
    ['deny', { name: 'pwsh_persistent', arguments: { command: 'sleep 240' } }, 'DENY'],
    // `ops_bash` ships with the separate dsh-ops package; the name stays in
    // SHELL_TOOLS so profiles that install it keep working. It never matches
    // when that package is absent, which is why no live tool uses it here.
    ['deny', { name: 'ops_bash', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', run_in_background: true } }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: { command: 'tail -f x', run_in_background: true } }, 'ALLOW'],
    // `script_path` excuses a call only for a tool configured as carrying one.
    // The host accepts undeclared arguments, so trusting the property alone let
    // any caller switch the guard off for a single call by adding it.
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', script_path: 'a.sh' } }, 'DENY'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', script_path: '' } }, 'DENY'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', script_path: ' ' } }, 'DENY'],
    ['exempt', { name: 'read', arguments: { path: 'x' } }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: {} }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: null }, 'ALLOW'],
    ['exempt', { name: 'pwsh' }, 'ALLOW'],
    ['exempt', {}, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 5' } }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: { command: 'ls -la' } }, 'ALLOW'],
    // Blocking waits are judged by their requested ceiling, not by a command.
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 3600000 } }, 'DENY'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 360000 } }, 'DENY'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 300000 } }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 10000 } }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: {} }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: null }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 600000 } }, 'DENY'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 240000 } }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true } }, 'ALLOW'],
    // A plain read returns what is already there, so its timeout is irrelevant.
    ['wait', { name: 'job_output', arguments: { job_id: 'x', timeout_ms: 600000 } }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: false, timeout_ms: 600000 } }, 'ALLOW'],
    ['wait', { name: 'job_list', arguments: {} }, 'ALLOW'],
    // A shell tool that happens to carry a timeout named for a wait is not one.
    ['exempt', { name: 'pwsh', arguments: { command: 'git status', timeout_ms: 600000 } }, 'ALLOW'],
];

/** Legal commands that must never be refused (false-positive watch list). */
const FALSE_POSITIVE = [
    'ls -la',
    'git status',
    'git commit -m "fix: sleep timeout handling"',
    'git commit -m don\'t care',
    'tail -n 50 app.log',
    // `tail -f --pid=N` terminates only when that process dies, which may be never
    // or an hour from now; refusing it is deliberate, so it is not listed here.
    'ping -c 3 localhost',
    'ping -n 4 localhost',
    'npm ci',
    'npm run build',
    'npm test',
    'docker build -f Dockerfile .',
    'docker compose up -d',
    'docker compose logs',
    'kubectl logs pod/web',
    'kubectl get pods',
    'curl -s https://api.example.com/health',
    'cat /var/log/app.log',
    'grep -r "watch" src/',
    'echo "Start-Sleep -Seconds 60"',
    'webpack --mode production',
    'journalctl -n 200',
    'docker logs web',
    'sleep 5',
    'sleep 19',
    'vite build',
    'nodemon --version',
    'watch --version',
    'command -v sleep',
    'sleep 300 &',
    "cat > run.sh <<'EOF'\nsleep 300\nEOF",
    // Shapes the new rules must keep out of: a word that is only text, a
    // detached container, a bounded transfer, a batch shell.
    'echo eval \'sleep 300\'',
    'git commit -m "iex Start-Sleep 300"',
    'docker run -d alpine sleep 300',
    'kubectl run mypod --image=nginx -- sleep 300',
    'bash script.sh',
    'cmd /c dir',
    'curl --connect-timeout 5 https://x',
    'curl -T 600 https://x',
    'Get-Content app.log -Tail 50',
    'timeout 19 npm test',
];

/** Config cases: [category, config, exec, expected]. Each mounts its own guard. */
const CONFIG = [
    ['config', undefined, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', null, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', 'nonsense', { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { minSeconds: 60 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'ALLOW'],
    ['config', { minSeconds: 60 }, { name: 'pwsh', arguments: { command: 'sleep 60' } }, 'DENY'],
    ['config', { minSeconds: 60 }, { name: 'pwsh', arguments: { command: 'Start-Sleep 30' } }, 'ALLOW'],
    ['config', { minSeconds: 5 }, { name: 'pwsh', arguments: { command: 'sleep 5' } }, 'DENY'],
    ['config', { minSeconds: 'abc' }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { minSeconds: -5 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { minSeconds: 0 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { shellTools: ['bash'] }, { name: 'bash', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: ['bash'] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'ALLOW'],
    ['config', { shellTools: [] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    // A malformed list falls back to the shipped set rather than silencing the
    // guard: the filter drops every entry, which leaves an empty set behind.
    ['config', { shellTools: ['', null, 7, {}] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: 'bash' }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: [null] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: ['bash', 'custom_shell'] }, { name: 'custom_shell', arguments: { command: 'tail -f x' } }, 'DENY'],
    // `maxWaitMs` bounds a blocking wait; omit it and the shipped 5 minutes apply.
    ['config', { maxWaitMs: 600000 }, { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 540000 } }, 'ALLOW'],
    ['config', { maxWaitMs: 60000 }, { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 540000 } }, 'DENY'],
    ['config', { maxWaitMs: 60000 }, { name: 'wait_agent', arguments: { timeout_ms: 30000 } }, 'ALLOW'],
    ['config', { maxWaitMs: 'abc' }, { name: 'wait_agent', arguments: { timeout_ms: 360000 } }, 'DENY'],
    ['config', { maxWaitMs: -1 }, { name: 'wait_agent', arguments: { timeout_ms: 360000 } }, 'DENY'],
];

let warnings = [];

function mountGuard(config) {
    const guards = [];
    warnings = [];
    apply({
        tools: { guard: (fn) => { guards.push(fn); return () => {}; } },
        logger: { warn: (...args) => { warnings.push(args); } },
    }, config);
    if (guards.length !== 1) throw new Error(`expected 1 guard, got ${guards.length}`);
    return guards[0];
}

const failures = [];
const stats = new Map();

function bump(category, passed) {
    const row = stats.get(category) ?? { total: 0, passed: 0 };
    row.total += 1;
    if (passed) row.passed += 1;
    stats.set(category, row);
}

for (const [category, command, expected, platform] of DETECT) {
    let actual;
    let detail = '';
    try {
        const reason = platform === undefined ? findBlocking(command) : findBlocking(command, 20, platform);
        actual = reason === null ? 'ALLOW' : 'BLOCK';
        detail = reason ?? '';
    } catch (error) {
        actual = 'THREW';
        detail = String(error?.message ?? error);
    }
    const passed = actual === expected;
    bump(category, passed);
    if (!passed) failures.push({ category, command, expected, actual, detail });
}

for (const [category, command, expected] of INTERACTIVE) {
    let actual;
    let detail = '';
    try {
        const reason = findInteractive(command);
        actual = reason === null ? 'ALLOW' : 'BLOCK';
        detail = reason ?? '';
    } catch (error) {
        actual = 'THREW';
        detail = String(error?.message ?? error);
    }
    const passed = actual === expected;
    bump(`interactive-${category}`, passed);
    if (!passed) failures.push({ category: 'interactive', command, expected, actual, detail });
}

// A command that waits for a person is refused in the background too: a background
// job has no stdin, so the prompt hangs and the completion notice never arrives.
{
    const mounted = mountGuard();
    const CASES = [
        ['foreground vim', { name: 'pwsh', arguments: { command: 'vim x.txt' } }, true],
        ['background vim', { name: 'pwsh', arguments: { command: 'vim x.txt', run_in_background: true } }, true],
        ['foreground sudo', { name: 'pwsh', arguments: { command: 'sudo apt install x' } }, true],
        ['background sudo', { name: 'pwsh', arguments: { command: 'sudo apt install x', run_in_background: true } }, true],
        ['background sleep', { name: 'pwsh', arguments: { command: 'sleep 300', run_in_background: true } }, false],
        ['foreground sleep', { name: 'pwsh', arguments: { command: 'sleep 300' } }, true],
    ];
    for (const [label, exec, expectDeny] of CASES) {
        const denial = mounted(exec);
        const passed = (typeof denial === 'string') === expectDeny;
        bump('interactive-exempt', passed);
        if (!passed) {
            failures.push({ category: 'interactive-exempt', command: label, expected: expectDeny ? 'DENY' : 'ALLOW', actual: typeof denial === 'string' ? 'DENY' : 'ALLOW', detail: String(denial ?? '') });
        }
    }

    // The denial explains why backgrounding does not help here.
    const blocked = mounted({ name: 'pwsh', arguments: { command: 'sudo apt install x', run_in_background: true } });
    const explains = typeof blocked === 'string' && /no stdin/.test(blocked);
    bump('interactive-exempt', explains);
    if (!explains) failures.push({ category: 'interactive-exempt', command: 'background denial names the stdin reason', expected: 'mentions no stdin', actual: String(blocked ?? ''), detail: '' });
}

// Polling: the same command repeated instead of waiting properly. The counter is
// per mount, which is why each case mounts its own guard.
{
    const poll = (config, command, times, extra = {}) => {
        const mounted = mountGuard(config);
        const verdicts = [];
        for (let i = 0; i < times; i += 1) {
            const d = mounted({ name: 'pwsh', arguments: { command, ...extra } });
            verdicts.push(typeof d === 'string');
        }
        return verdicts;
    };

    // Default limit is 8: eight allowed, the ninth refused.
    const first = poll(undefined, 'docker ps', 9);
    const defaultOk = first.slice(0, 8).every((d) => d === false) && first[8] === true;
    bump('polling', defaultOk);
    if (!defaultOk) failures.push({ category: 'polling', command: 'default allows 8 then refuses', expected: 'F,F,F,F,F,F,F,F,T', actual: first.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // Each distinct command has its own count.
    const mounted = mountGuard();
    for (let i = 0; i < 8; i += 1) mounted({ name: 'pwsh', arguments: { command: 'docker ps' } });
    const otherAllowed = mounted({ name: 'pwsh', arguments: { command: 'docker images' } }) === undefined;
    const firstRefused = typeof mounted({ name: 'pwsh', arguments: { command: 'docker ps' } }) === 'string';
    const separateOk = otherAllowed && firstRefused;
    bump('polling', separateOk);
    if (!separateOk) failures.push({ category: 'polling', command: 'counts are per command', expected: 'other allowed, original refused', actual: `${otherAllowed},${firstRefused}`, detail: '' });

    // Spacing does not evade it: the key is normalised.
    const spaced = poll(undefined, 'docker   ps', 9);
    const spacingOk = spaced[8] === true;
    bump('polling', spacingOk);
    if (!spacingOk) failures.push({ category: 'polling', command: 'normalised key counts spacing variants', expected: 'refused at 9', actual: spaced.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // A backgrounded call is not the shape this rule targets.
    const bgRuns = poll(undefined, 'docker ps', 12, { run_in_background: true });
    const bgOk = bgRuns.every((d) => d === false);
    bump('polling', bgOk);
    if (!bgOk) failures.push({ category: 'polling', command: 'backgrounded calls are not counted', expected: 'all allowed', actual: bgRuns.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // A refused delay never ran, so it must not advance a poll count.
    const mixed = mountGuard();
    for (let i = 0; i < 12; i += 1) mixed({ name: 'pwsh', arguments: { command: 'sleep 300' } });
    const afterDelays = [];
    for (let i = 0; i < 9; i += 1) {
        afterDelays.push(typeof mixed({ name: 'pwsh', arguments: { command: 'docker ps' } }) === 'string');
    }
    const notPolluted = afterDelays.slice(0, 8).every((d) => d === false) && afterDelays[8] === true;
    bump('polling', notPolluted);
    if (!notPolluted) failures.push({ category: 'polling', command: 'refused delays do not count as repeats', expected: 'F..F,T', actual: afterDelays.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // Configuration: 0 disables, other numbers move the boundary, malformed falls back.
    const disabled = poll({ pollRepeat: 0 }, 'docker ps', 15);
    const disabledOk = disabled.every((d) => d === false);
    bump('polling', disabledOk);
    if (!disabledOk) failures.push({ category: 'polling', command: 'pollRepeat: 0 disables', expected: 'all allowed', actual: 'refused', detail: '' });

    const tight = poll({ pollRepeat: 2 }, 'docker ps', 4);
    const tightOk = tight[1] === false && tight[2] === true;
    bump('polling', tightOk);
    if (!tightOk) failures.push({ category: 'polling', command: 'pollRepeat: 2 allows two', expected: 'F,F,T,T', actual: tight.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    const fallback = poll({ pollRepeat: 'abc' }, 'docker ps', 9);
    const fallbackOk = fallback[8] === true;
    bump('polling', fallbackOk);
    if (!fallbackOk) failures.push({ category: 'polling', command: 'malformed pollRepeat falls back to 8', expected: 'refused at 9', actual: fallback.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // The refusal says what it is and names the alternative.
    const explaining = mountGuard();
    for (let i = 0; i < 8; i += 1) explaining({ name: 'pwsh', arguments: { command: 'docker ps' } });
    const denial = explaining({ name: 'pwsh', arguments: { command: 'docker ps' } });
    const explainsOk = typeof denial === 'string' && /polling/.test(denial) && /run_in_background/.test(denial);
    bump('polling', explainsOk);
    if (!explainsOk) failures.push({ category: 'polling', command: 'refusal names polling and the alternative', expected: 'both words', actual: String(denial ?? ''), detail: '' });

    // The table is bounded: many distinct commands clear it rather than grow forever.
    const bounded = mountGuard();
    for (let i = 0; i < 400; i += 1) bounded({ name: 'pwsh', arguments: { command: `echo ${i}` } });
    const stillWorks = (() => {
        for (let i = 0; i < 8; i += 1) bounded({ name: 'pwsh', arguments: { command: 'docker ps' } });
        return typeof bounded({ name: 'pwsh', arguments: { command: 'docker ps' } }) === 'string';
    })();
    bump('polling', stillWorks);
    if (!stillWorks) failures.push({ category: 'polling', command: 'still refuses after the table was cleared', expected: 'refused', actual: 'allowed', detail: '' });
}

// The prompt rule is paid on every request, so its size is capped and checked.
{
    const mounted = [];
    let captured = null;
    let disposed = false;
    const returnedDisposer = apply({
        tools: { guard: (fn) => { mounted.push(fn); return () => {}; } },
        logger: { warn: () => {} },
        systemPrompt: {
            section: (s) => { captured = s; return () => { disposed = true; }; },
            getSectionOrder: () => 7,
        },
    });
    const sizeOk = captured !== null && captured.text().length <= PROMPT_MAX_CHARS;
    bump('prompt', sizeOk);
    if (!sizeOk) failures.push({ category: 'prompt', command: 'section within PROMPT_MAX_CHARS', expected: `<= ${PROMPT_MAX_CHARS}`, actual: String(captured?.text?.().length ?? 'no section'), detail: '' });

    const namesRule = captured !== null && /run_in_background/.test(captured.text());
    bump('prompt', namesRule);
    if (!namesRule) failures.push({ category: 'prompt', command: 'section names the alternative', expected: 'mentions run_in_background', actual: captured?.text?.() ?? '', detail: '' });

    const disposedOk = disposed === false;
    bump('prompt', disposedOk);
    if (!disposedOk) failures.push({ category: 'prompt', command: 'section must not be disposed at mount', expected: 'still registered', actual: 'disposed', detail: '' });

    // Cordis collects the value `apply` returns, so unloading calls it; the section
    // must come down with the guard rather than outliving it.
    const release = returnedDisposer;
    let disposedOnUnload = false;
    if (typeof release === 'function') {
        release();
        disposedOnUnload = disposed === true;
    }
    bump('prompt', disposedOnUnload);
    if (!disposedOnUnload) failures.push({ category: 'prompt', command: 'unload disposes the section', expected: 'disposed', actual: 'still registered', detail: '' });

    // The contract the real host keeps (`dsh-system-prompt`): `getSectionOrder`
    // returns undefined for a name outside its table, and `section()` throws on
    // a non-finite order. The stub above returns a number for every name, which
    // hid a version that anchored on a key the host does not have: the section
    // was never registered and the throw was swallowed. Each case below must
    // register exactly one section with a finite order.
    {
        const cases = [
            ['known key TOOL_JOBS', { TOOL_BASH: 1000, TOOL_PWSH: 1010, TOOL_JOBS: 1600, MCP_SERVERS: 3100 }, 1601],
            ['unknown key falls back', { TOOL_BASH: 1000 }, 1601],
            ['no getSectionOrder falls back', undefined, 1601],
        ];
        for (const [label, table, expectedOrder] of cases) {
            const registered = [];
            let guardHere = null;
            try {
                apply({
                    tools: { guard: (fn) => { guardHere = fn; return () => {}; } },
                    logger: { warn: () => {} },
                    systemPrompt: {
                        ...(table === undefined ? {} : { getSectionOrder: (name) => table[name] }),
                        section: (s) => {
                            if (!Number.isFinite(s.order)) throw new TypeError(`prompt section "${s.name}" order must be a finite number`);
                            registered.push(s);
                            return () => {};
                        },
                    },
                });
                const ok = registered.length === 1 && registered[0].order === expectedOrder && typeof guardHere === 'function';
                bump('prompt', ok);
                if (!ok) failures.push({ category: 'prompt', command: `section order: ${label}`, expected: `1 section @${expectedOrder}`, actual: `${registered.length} section(s) @${registered.map((s) => s.order).join(',')}`, detail: '' });
            } catch (error) {
                bump('prompt', false);
                failures.push({ category: 'prompt', command: `section order: ${label}`, expected: 'no throw', actual: String(error?.message ?? error), detail: '' });
            }
        }
    }

    // A host without the seam still gets enforcement.
    let guardWithout = null;
    try {
        apply({ tools: { guard: (fn) => { guardWithout = fn; return () => {}; } }, logger: { warn: () => {} } });
        const denies = typeof guardWithout?.({ name: 'pwsh', arguments: { command: 'sleep 300' } }) === 'string';
        bump('prompt', denies);
        if (!denies) failures.push({ category: 'prompt', command: 'no systemPrompt still enforces', expected: 'DENY', actual: 'ALLOW', detail: '' });
    } catch (error) {
        bump('prompt', false);
        failures.push({ category: 'prompt', command: 'no systemPrompt must not throw', expected: 'no throw', actual: String(error?.message ?? error), detail: '' });
    }

    // A seam that throws must not take the guard down with it.
    let guardWhenBroken = null;
    try {
        apply({
            tools: { guard: (fn) => { guardWhenBroken = fn; return () => {}; } },
            logger: { warn: () => {} },
            systemPrompt: { section: () => { throw new Error('seam broke'); }, getSectionOrder: () => 1 },
        });
        const denies = typeof guardWhenBroken?.({ name: 'pwsh', arguments: { command: 'sleep 300' } }) === 'string';
        bump('prompt', denies);
        if (!denies) failures.push({ category: 'prompt', command: 'throwing seam still enforces', expected: 'DENY', actual: 'ALLOW', detail: '' });
    } catch (error) {
        bump('prompt', false);
        failures.push({ category: 'prompt', command: 'throwing seam must not throw', expected: 'no throw', actual: String(error?.message ?? error), detail: '' });
    }
}

const guard = mountGuard();
for (const [category, exec, expected] of HANDLER) {
    let actual;
    let detail = '';
    try {
        const denial = guard(exec);
        actual = typeof denial === 'string' ? 'DENY' : 'ALLOW';
        detail = typeof denial === 'string' ? denial : '';
    } catch (error) {
        actual = 'THREW';
        detail = String(error?.message ?? error);
    }
    const passed = actual === expected;
    bump(category, passed);
    if (!passed) failures.push({ category, command: JSON.stringify(exec), expected, actual, detail });
}

for (const [category, config, exec, expected] of CONFIG) {
    let actual;
    let detail = '';
    try {
        const mounted = mountGuard(config);
        const denial = mounted(exec);
        actual = typeof denial === 'string' ? 'DENY' : 'ALLOW';
        detail = typeof denial === 'string' ? denial : '';
    } catch (error) {
        actual = 'THREW';
        detail = String(error?.message ?? error);
    }
    const passed = actual === expected;
    bump(category, passed);
    if (!passed) {
        failures.push({ category, command: `config=${JSON.stringify(config)} exec=${JSON.stringify(exec)}`, expected, actual, detail });
    }
}

// A throwing detector must fail open and say so, rather than passing silently.
{
    const exploding = mountGuard({ shellTools: ['bash'], minSeconds: 20 });
    let actual;
    let detail = '';
    try {
        const denial = exploding({ name: 'bash', arguments: Object.defineProperty({}, 'command', {
            get() { throw new TypeError('detector blew up'); },
        }) });
        actual = denial === undefined ? 'ALLOW' : 'DENY';
        detail = warnings.length > 0 ? `warned:${warnings.length}` : 'no-warning';
    } catch (error) {
        actual = 'THREW';
        detail = String(error?.message ?? error);
    }
    const passed = actual === 'ALLOW' && warnings.length > 0;
    bump('config', passed);
    if (!passed) failures.push({ category: 'config', command: 'throwing detector fails open + logs', expected: 'ALLOW', actual, detail });
}

// The refusal names a direction to try next, and the direction matches the shape
// of what was refused. A direction, not a replacement command: the guard cannot
// see why the call was written, so it must not claim to know the fix.
{
    const GUIDANCE = [
        ['sleep', 'sleep 300', /Say what the delay is waiting for/],
        ['sleep', 'Start-Sleep -Seconds 30', /Say what the delay is waiting for/],
        ['loop', 'for i in $(seq 1 40); do sleep 30; done', /Decide what the loop is really waiting for/],
        ['loop', 'until grep -q x log; do sleep 60; done', /Decide what the loop is really waiting for/],
        ['watch', 'watch date', /a command that re-runs itself/],
        ['follow', 'tail -f app.log', /Read the end of the log once/],
        ['follow', 'docker compose logs -f', /Read the end of the log once/],
        ['server', 'vite', /a server is meant to outlive/],
        ['server', 'npm run dev', /a server is meant to outlive/],
    ];
    for (const [category, command, pattern] of GUIDANCE) {
        const mounted = mountGuard();
        const denial = mounted({ name: 'pwsh', arguments: { command } });
        const passed = typeof denial === 'string' && pattern.test(denial);
        bump('guidance', passed);
        if (!passed) {
            failures.push({ category: 'guidance', command, expected: String(pattern), actual: typeof denial === 'string' ? denial : 'ALLOW', detail: '' });
        }
    }

    // The wait tools keep their own advice: the fix is a shorter ceiling, not a
    // background job, and the two are not interchangeable.
    const forWait = mountGuard();
    const waitDenial = forWait({ name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 600000 } });
    const waitOk = typeof waitDenial === 'string' && /timeout_ms of 300000 or less/.test(waitDenial);
    bump('guidance', waitOk);
    if (!waitOk) failures.push({ category: 'guidance', command: 'wait tool keeps its own advice', expected: 'ceiling advice', actual: String(waitDenial), detail: '' });

    // `wait_agent` has no job to read: its fix is to end the turn and let the
    // completion notice reopen it. Offering `job_output({ wait: false })` sent
    // the model to a tool that takes a job id, and "retry with a smaller
    // timeout" taught it to split one wait into N (P0-3).
    const forAgent = mountGuard({ maxWaitMs: 60000 });
    const agentDenial = forAgent({ name: 'wait_agent', arguments: { timeout_ms: 600000 } });
    const agentOk = typeof agentDenial === 'string'
        && /End the turn; the subagent completion notice opens the next one\./.test(agentDenial)
        && /Do not retry with a smaller timeout\./.test(agentDenial)
        && !/job_output/.test(agentDenial);
    bump('guidance', agentOk);
    if (!agentOk) failures.push({ category: 'guidance', command: 'wait_agent advice names the completion notice', expected: 'no job_output, no retry hint', actual: String(agentDenial), detail: '' });

    // A default 30 s `wait_agent` is under the single-call ceiling: refusing it
    // would refuse the host's own default (P0-3).
    const defaultAgent = mountGuard({ maxWaitMs: 60000 })({ name: 'wait_agent', arguments: {} });
    const defaultAgentOk = defaultAgent === undefined;
    bump('guidance', defaultAgentOk);
    if (!defaultAgentOk) failures.push({ category: 'guidance', command: 'default wait_agent is allowed', expected: 'ALLOW', actual: String(defaultAgent), detail: '' });

    // Guidance is keyed on the verdict's kind, not on words in the sentence it
    // produced. Every kind must reach a branch of its own — a kind falling
    // through to the generic line is a missing entry, not a rewording.
    // The detector is asked for its verdict directly, so this pins the mapping
    // even if a sentence is later rewritten.
    const KIND_GUIDANCE = [
        ['sleep', 'a 300s foreground sleep', /Say what the delay is waiting for/],
        ['loop', 'a loop holding 1200s in the foreground (40 x 30s)', /Decide what the loop is really waiting for/],
        ['watch', 'a `watch` loop that never returns', /a command that re-runs itself/],
        ['follow', 'a following `tail` that never returns', /Read the end of the log once/],
        ['follow', 'a follow-mode log reader that never returns', /Read the end of the log once/],
        ['server', 'a dev server that never returns', /a server is meant to outlive/],
        ['ping', 'a `ping` without a count that never returns', /Bound the run with a packet count/],
        ['process', 'a `Start-Process -Wait`/`Wait-Process` with no timeout that lasts as long as the process does', /give the wait a timeout/],
        ['receive', 'a `Receive-Job -Wait` that waits for the job to finish', /without `-Wait`/],
        ['wait', 'a 600s blocking wait', /Pass a shorter timeout_ms/],
        ['interactive', 'interactive: `sudo` waits for a password', /Make it non-interactive/],
    ];
    for (const [kind, reason, pattern] of KIND_GUIDANCE) {
        const denial = guidanceFor({ kind, reason });
        const passed = typeof denial === 'string' && pattern.test(denial);
        bump('guidance', passed);
        if (!passed) {
            failures.push({ category: 'guidance', command: `kind ${kind} keeps its own advice`, expected: String(pattern), actual: String(denial), detail: '' });
        }
    }

    // The generic line is the only fallback, and it must name the background job:
    // a refusal that explains nothing is worse than one that names a direction.
    const generic = guidanceFor({ kind: 'a-kind-no-rule-produces', reason: 'something new' });
    const genericOk = /run_in_background|background job/.test(generic);
    bump('guidance', genericOk);
    if (!genericOk) failures.push({ category: 'guidance', command: 'unknown kind falls back to generic advice', expected: 'names a background job', actual: generic, detail: '' });

    // Every kind the rules define has an entry: the switch's default must be
    // unreachable for them. This is the guard against a future rule that adds a
    // kind and forgets the advice.
    const unmapped = Object.values(KINDS).filter((kind) => guidanceFor({ kind, reason: 'x' }).includes('Start it in a background job and collect it with job_output, or add a bound'));
    const exhaustive = unmapped.length === 0;
    bump('guidance', exhaustive);
    if (!exhaustive) failures.push({ category: 'guidance', command: 'every KINDS value has its own advice', expected: 'no kind on the generic line', actual: `unmapped: ${unmapped.join(', ')}`, detail: '' });
}

// Repeated refusals escalate once, at the third, and then stay put: an agent that
// is refused again is usually rephrasing the same intent, not changing approach.
{
    const mounted = mountGuard();
    const lines = [];
    for (let i = 1; i <= 5; i += 1) {
        lines.push(mounted({ name: 'pwsh', arguments: { command: `sleep ${100 + i}` } }));
    }
    const escalatesAtThird = !/refusal #/.test(lines[0])
        && !/refusal #/.test(lines[1])
        && /refusal #3 in this session/.test(lines[2]);
    bump('guidance', escalatesAtThird);
    if (!escalatesAtThird) failures.push({ category: 'guidance', command: 'escalation starts at the third refusal', expected: 'no,no,yes', actual: lines.map((l) => (/refusal #/.test(l) ? 'yes' : 'no')).join(','), detail: '' });

    // It does not keep escalating: the wording is added once and only the number
    // moves after that. A second sentence per refusal would be noise.
    const sentences = (line) => (line.match(/[.!?](?:\s|$)/g) ?? []).length;
    const stable = sentences(lines[2]) === sentences(lines[4]);
    bump('guidance', stable);
    if (!stable) failures.push({ category: 'guidance', command: 'escalated text stops growing', expected: 'same sentence count', actual: `${sentences(lines[2])} vs ${sentences(lines[4])}`, detail: '' });

    // Allowed calls and background jobs are not refusals, so they do not advance it.
    const fresh = mountGuard();
    fresh({ name: 'pwsh', arguments: { command: 'git status' } });
    fresh({ name: 'pwsh', arguments: { command: 'sleep 300', run_in_background: true } });
    fresh({ name: 'read', arguments: { path: 'x' } });
    const firstCounted = fresh({ name: 'pwsh', arguments: { command: 'sleep 300' } });
    const notCounted = !/refusal #/.test(firstCounted);
    bump('guidance', notCounted);
    if (!notCounted) failures.push({ category: 'guidance', command: 'only refusals advance the counter', expected: 'plain', actual: firstCounted, detail: '' });
}

const falsePositives = [];
for (const command of FALSE_POSITIVE) {
    let reason = null;
    try {
        reason = findBlocking(command);
    } catch (error) {
        reason = `THREW: ${String(error?.message ?? error)}`;
    }
    if (reason !== null) falsePositives.push({ command, reason });
}

// Refusal logging is capped and rate-limited: a guard firing in a loop must not
// turn the session log into a wall of one-line warnings.
{
    const refusals = [];
    let burst = null;
    apply({
        tools: { guard: (fn) => { burst = fn; return () => {}; } },
        logger: { warn: (...args) => { refusals.push(args.join(' ')); } },
    });
    for (let i = 0; i < 500; i += 1) burst({ name: 'pwsh', arguments: { command: 'sleep 300' } });
    // 500 refusals in one burst collapse to a single line, because of the gap.
    const burstOk = refusals.length === 1;
    bump('logging', burstOk);
    if (!burstOk) failures.push({ category: 'logging', command: '500 refusals in one burst', expected: '1 line', actual: `${refusals.length} lines`, detail: refusals.slice(0, 3).join(' | ') });

    // Nothing is logged for a command that is allowed through.
    const before = refusals.length;
    burst({ name: 'pwsh', arguments: { command: 'git status' } });
    const quietOk = refusals.length === before;
    bump('logging', quietOk);
    if (!quietOk) failures.push({ category: 'logging', command: 'allowed command stays quiet', expected: 'no line', actual: `${refusals.length - before} line(s)`, detail: '' });

    // A logger that throws must not break the guard: checkGuards() has no
    // try/catch of its own, so an exception here would escape into the pipeline.
    let fragile = null;
    apply({
        tools: { guard: (fn) => { fragile = fn; return () => {}; } },
        logger: { warn: () => { throw new Error('logger exploded'); } },
    });
    let survived;
    try {
        survived = typeof fragile({ name: 'pwsh', arguments: { command: 'sleep 300' } }) === 'string';
    } catch {
        survived = false;
    }
    bump('logging', survived);
    if (!survived) failures.push({ category: 'logging', command: 'throwing logger still yields a denial', expected: 'denial string', actual: 'threw or allowed', detail: '' });
}

// An oversized command is analyzed only up to the scan bound; past it the guard
// fails open rather than guessing.
{
    const filler = 'git status\n'.repeat(7000);
    const headOk = findBlocking('sleep 300\n' + filler) !== null;
    bump('logging', headOk);
    if (!headOk) failures.push({ category: 'logging', command: 'blocking command at the head of an oversized line', expected: 'BLOCK', actual: 'ALLOW', detail: '' });

    const tailOk = findBlocking(filler + 'sleep 300') === null;
    bump('logging', tailOk);
    if (!tailOk) failures.push({ category: 'logging', command: 'blocking command past the scan bound', expected: 'ALLOW (fails open)', actual: 'BLOCK', detail: '' });
}

// The loop match rescans a body per loop head, so a text full of heads and one
// trailing `done` used to take about 870 ms at 64 KiB — a synchronous stall in
// `checkGuards()`. The pass is gated and bounded now; this pins the bound.
{
    const blob = 'for do '.repeat(9400).slice(0, 65536);
    const started = performance.now();
    findBlocking(blob);
    const elapsed = performance.now() - started;
    const bounded = elapsed < 200;
    bump('performance', bounded);
    if (!bounded) failures.push({ category: 'performance', command: "64 KiB of 'for do ' heads", expected: '< 200ms', actual: `${elapsed.toFixed(0)}ms`, detail: '' });

    const realistic = 'for f in *.txt; do wc -l "$f"; done; '.repeat(50);
    const startedReal = performance.now();
    findBlocking(realistic);
    const realElapsed = performance.now() - startedReal;
    const cheap = realElapsed < 50;
    bump('performance', cheap);
    if (!cheap) failures.push({ category: 'performance', command: 'a realistic 2 KB loop script', expected: '< 50ms', actual: `${realElapsed.toFixed(0)}ms`, detail: '' });
}

// A delay is written in whole units when it is one, so `sleep 3600` reads as `1h`
// rather than `3600s`, and a millisecond-derived figure is not printed to three
// decimals.
{
    const CASES = [
        ['sleep 3600', '1h'],
        ['sleep 60', '1m'],
        ['sleep 90', '90s'],
        ['sleep 86400', '1d'],
        ['sleep 20', '20s'],
        ['Start-Sleep -Milliseconds 20001', '20s'],
        ['Start-Sleep -Milliseconds 30500', '30.5s'],
    ];
    for (const [command, expected] of CASES) {
        const reason = findBlocking(command);
        const passed = typeof reason === 'string' && reason.includes(expected);
        bump('sleep', passed);
        if (!passed) failures.push({ category: 'sleep', command: `${command} reads as ${expected}`, expected, actual: String(reason ?? 'ALLOW'), detail: '' });
    }
}

// The refusal count and the repeat table are per agent: one mounted row serves
// every agent in the process, and a shared counter charged one agent's refusals
// to another.
{
    const mounted = mountGuard();
    const agentA = { id: 'a' };
    const agentB = { id: 'b' };
    const refusalFor = (agent, command) => mounted({ name: 'pwsh', agent, arguments: { command } });
    // Two refusals for A and two for B: neither has reached the third yet.
    refusalFor(agentA, 'sleep 300');
    refusalFor(agentA, 'sleep 301');
    refusalFor(agentB, 'sleep 300');
    const notEscalated = !/refusal #/.test(String(refusalFor(agentB, 'sleep 301')));
    bump('guidance', notEscalated);
    if (!notEscalated) failures.push({ category: 'guidance', command: 'a refusal count is per agent', expected: 'no escalation for B', actual: 'escalated', detail: '' });

    // A's third refusal does escalate, so the counter is not simply dead.
    const escalated = /refusal #3/.test(String(refusalFor(agentA, 'sleep 302')));
    bump('guidance', escalated);
    if (!escalated) failures.push({ category: 'guidance', command: "A's own third refusal escalates", expected: 'refusal #3', actual: 'no escalation', detail: '' });

    // Repeats are per agent too: A may exceed the limit while B, which has only
    // run the same command as often as the limit allows, stays clear.
    const poller = mountGuard({ pollRepeat: 3, pollWindowMs: 60000 });
    const run = (agent) => poller({ name: 'pwsh', agent, arguments: { command: 'npm run build' } });
    run(agentA); run(agentA); run(agentA);
    const bClear = run(agentB) === undefined && run(agentB) === undefined && run(agentB) === undefined;
    bump('polling', bClear);
    if (!bClear) failures.push({ category: 'polling', command: 'B is not charged A\'s repeats', expected: 'allowed at 3', actual: 'refused', detail: '' });

    const aRefused = run(agentA) !== undefined;
    bump('polling', aRefused);
    if (!aRefused) failures.push({ category: 'polling', command: 'A is refused on its own fifth run', expected: 'refused', actual: 'allowed', detail: '' });
}

// A command too long to be a check is not counted as a repeat at all, so the
// repeat table stays bounded by bytes as well as by entries.
{
    const poller = mountGuard({ pollRepeat: 1, pollWindowMs: 60000 });
    const huge = 'echo ' + 'x'.repeat(5000);
    let allowed = true;
    for (let i = 0; i < 5; i += 1) {
        if (poller({ name: 'pwsh', arguments: { command: huge } }) !== undefined) allowed = false;
    }
    bump('polling', allowed);
    if (!allowed) failures.push({ category: 'polling', command: 'an over-long command is not a poll', expected: 'all allowed', actual: 'refused', detail: '' });
}

// `-Wait:$false` does not wait, and `-Wait:$true` does.
{
    const notWaiting = findBlocking('Start-Process -Wait:$false x') === null;
    bump('procwait', notWaiting);
    if (!notWaiting) failures.push({ category: 'procwait', command: 'Start-Process -Wait:$false x', expected: 'ALLOW', actual: 'BLOCK', detail: '' });

    const waiting = findBlocking('Start-Process -Wait:$true x') !== null;
    bump('procwait', waiting);
    if (!waiting) failures.push({ category: 'procwait', command: 'Start-Process -Wait:$true x', expected: 'BLOCK', actual: 'ALLOW', detail: '' });

    const bounded = findBlocking('Start-Process -Wait -Timeout 5 x') === null;
    bump('procwait', bounded);
    if (!bounded) failures.push({ category: 'procwait', command: 'Start-Process -Wait -Timeout 5 x', expected: 'ALLOW', actual: 'BLOCK', detail: '' });
}

const rows = [...stats.entries()].sort((a, b) => a[0].localeCompare(b[0]));
let total = 0;
let passed = 0;
for (const [, row] of rows) {
    total += row.total;
    passed += row.passed;
}

console.log(`plugin: ${name}`);
console.log('');
console.log('category      total  passed  failed');
for (const [category, row] of rows) {
    console.log(`${category.padEnd(13)} ${String(row.total).padStart(5)}  ${String(row.passed).padStart(6)}  ${String(row.total - row.passed).padStart(6)}`);
}
console.log(`${'TOTAL'.padEnd(13)} ${String(total).padStart(5)}  ${String(passed).padStart(6)}  ${String(total - passed).padStart(6)}`);
console.log('');
console.log(`false-positive watch list: ${FALSE_POSITIVE.length} legal commands, ${falsePositives.length} wrongly refused`);

if (failures.length > 0) {
    console.log('');
    console.log('FAILURES:');
    for (const f of failures) {
        console.log(`  [${f.category}] ${f.command}`);
        console.log(`    expected=${f.expected} actual=${f.actual} ${f.detail}`);
    }
}
if (falsePositives.length > 0) {
    console.log('');
    console.log('FALSE POSITIVES:');
    for (const f of falsePositives) console.log(`  ${f.command}  ->  ${f.reason}`);
}

const ok = failures.length === 0 && falsePositives.length === 0;
console.log('');
console.log(ok ? 'RESULT: PASS' : 'RESULT: FAIL');
process.exit(ok ? 0 : 1);
