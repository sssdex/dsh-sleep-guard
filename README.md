# dsh-sleep-guard

[![test](https://github.com/guagua159/dsh-sleep-guard/actions/workflows/test.yml/badge.svg)](https://github.com/guagua159/dsh-sleep-guard/actions/workflows/test.yml)

A DeepSeek Harness bundle that refuses shell commands and blocking waits that would hold the whole turn, and points the agent at background jobs instead.

The agent cannot act while a foreground command is running. `sleep 300`, `tail -f`, and `npm run dev` each hold the turn for minutes or forever, so the work they wait for cannot overlap with anything else. This plugin denies those calls with a `ctx.tools.guard()`: the decision is synchronous, it lands after the extensible pre-execute policy, and no later listener can turn the refusal back into permission — so registration order does not matter. The alternative is named in the message.

## What it refuses

| Command | Condition |
| --- | --- |
| `sleep` | 20 seconds or more, including `20s`, `2m`, `1h`, `1d` suffixes and absolute paths such as `/usr/bin/sleep` |
| `Start-Sleep` | 20 seconds or more, in the flag form (`-Seconds 60`, `-Milliseconds:30000`, abbreviable to `-s` / `-m`) and the positional form (`Start-Sleep 60`, `Sleep 60`) |
| `tail` | `-f`, `-F`, `--follow`, `--follow=name` |
| `ping`, `ping6` | runs until interrupted: on MSYS/Linux any call without `-c N`, on Windows only `-t`. A bare Windows `ping host` sends four echoes and returns in about 3 s, so it is allowed; a count is a bound but not a short one, so `ping -n 600` — one echo a second for ten minutes — is refused, while `-n 4` is not; `-h`, `--help`, `-V`, and `--version` print and return everywhere |
| `watch` | always, except `--version` / `--help` |
| `journalctl` | `-f`, `--follow` |
| `docker logs`, `docker compose logs`, `docker-compose logs`, `kubectl logs` | `-f`, `--follow`; compose global options (`-f box.yml`, `-p proj`) do not shift the verb out of view |
| `vite` | except `build` and `optimize`, which exit |
| `nodemon`, `webpack serve` | always, except `--version` / `--help` |
| `npm`/`pnpm`/`yarn`/`bun` `start`, `dev`, `serve`, `watch`, `run <one of those>` | always |
| `Start-Process -Wait`, `Wait-Process`, `Wait-Job`, `$p.WaitForExit()` | with no `-Timeout` / timeout argument, or with one that names 20 seconds or more (`Wait-Process -Timeout 600`, `WaitForExit(600000)`); a short bound (`-Timeout 5`, `WaitForExit(5000)`) is allowed |
| `job_output` | `wait: true` with `timeout_ms` above the wait bound (5 minutes by default) |
| `wait_agent` | `timeout_ms` above the wait bound (5 minutes by default) |
| a `for`/`while`/`until` loop | whose body or condition reaches a `sleep`, when the loop as a whole holds the turn for 20 seconds or more; a `while true`/`while :` is refused whatever its body does, and a backgrounded `sleep` joined by a `wait` counts as foreground — at the top level too, so `sleep 300 & wait` is refused while `sleep 300 &` is not |

Commands are split on `&&`, `||`, `;`, `|`, `&`, and line breaks — including a lone carriage return — before each segment is checked. A segment backgrounded with `&` returns immediately, so it is allowed: `sleep 300 &` costs nothing, unless a later bare `wait` joins it back into the foreground. Comments are dropped before every pass — a `#` that starts a word runs to the end of its line, and PowerShell `<# … #>` blocks go too — so `Get-Date # Start-Sleep 300` is not read as a sleep. Leading `VAR=value` assignments, wrappers such as `sudo`, `env`, `nohup`, `time`, `nice`, `stdbuf`, `command`, `exec`, and `busybox`, and command runners (`npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn exec`) are stepped over together with their own options, so `sudo -u root sleep 300` and `npx vite` are still seen. Heredoc bodies and PowerShell here-strings (`@'…'@`, `@"…"@`) are treated as file contents, not commands; `<<` inside arithmetic (`x=$((1<<n))`) is a bit shift and opens nothing. Quoted text is stripped first, so `echo "sleep 240"` is allowed — but an unpaired quote stays literal text, so `git commit -m don't care; sleep 300` no longer hides the sleep.

A PowerShell assignment prefix is stripped before the command word is read. `$out = sleep 300`, `$out=sleep 300`, `$null = …`, `$a.b = …`, `$env:X = …` and `$script:x = …` all still run the command on the right of the `=`, so the left side must not be taken for the command name — which is exactly what happened while only the `VAR=value` form was recognised, and it hid every blocking call written that way. Chained assignments (`$a = $b = sleep 300`) are stripped too. A `$`-prefixed word that is not followed by `=` is left alone, because `$x sleep 300` is not valid PowerShell and guessing there would be inventing a rule.

A loop is checked before the per-segment pass, because splitting on `;` cuts `do sleep 30; done` into pieces that no longer look like a loop. The hold is the whole loop, not one pass: `for i in $(seq 1 30); do sleep 10; done` is five minutes of a frozen turn even though no single sleep crosses the threshold. The iteration count is read from `$(seq 1 N)` or counted in a literal word list. The sleep may sit in the condition rather than the body — `while sleep 60; do …; done` checks, runs, checks again, and the check is the delay — so the header is read when the body has none. `while true` and `while :` have no exit path and are refused whatever their body does: a `while true; do echo x; done` never returns either. A backgrounded sleep in the body returns at once and is not the delay, unless a `wait` joins it — `for i in $(seq 1 40); do sleep 30 & wait; done` blocks for the full 20 minutes, and `sleep 300 & wait` blocks for five. Comments are dropped before this pass, so a commented-out `# while true; …` is not read as a real loop. A loop whose body and condition have no `sleep` — `for f in *.txt; do wc -l "$f"; done` — is allowed, because it ends when the glob does. The loop pass is gated on a `done` being present and scans at most 64 loop heads, so a generated blob full of unbalanced heads costs a few milliseconds instead of a synchronous stall.

A blocking wait spends the turn exactly like a foreground delay, so the two wait tools are bounded the same way. `job_output({ wait: true })` and `wait_agent` return as soon as their condition is met, so their `timeout_ms` is a ceiling rather than a planned delay — the limit is therefore generous (5 minutes) and does not forbid waiting. Exceeding it is refused with an instruction to shorten the ceiling or to read with `wait: false` between steps. `job_output` without `wait: true` returns at once and is never refused. The judge sees only the call, so a wait on a job that has already settled is refused too; the retry with a shorter ceiling then returns the output immediately.

## Polling

Running the same check over and over is the substitute for waiting: `docker ps`, look, `docker ps`, look. Each round costs a full turn, and it is exactly what the advice "lift the check out of the loop" is trying to stop.

The same command more than **8 times inside 2 minutes** is refused, with the alternative named. The count is per agent and per command text after whitespace normalisation, so `docker   ps` and `docker ps` are one command, while two agents iterating on the same build are counted separately. Backgrounded calls are not counted — that shape returns at once — and neither are calls refused for something else, since a refused command never ran.

The default is 8 rather than a tight 3 or 5 because the tight values were measured against real sessions and punished legitimate work: a `dotnet build` re-run while iterating on compile errors is the same command several times inside two minutes, and refusing it costs the agent its build. At 8, replaying 4,832 recorded shell calls refuses exactly one — a benchmark script run 9 times in 120 s, which is real polling. Set `pollRepeat: 5` for the tight setting.

This is the only state the guard keeps. It is bounded twice: expired entries are dropped on each pass, a command longer than 4 KiB is not a check and is never keyed at all, and the table is cleared once it reaches 256 commands — so a miss costs a missed refusal rather than a wrong one.

## What it refuses besides delays

A command that stops and waits for a **person** is a different failure: the delay has no end, and the prompt is usually invisible — the call simply never returns. `sudo` without `-n` asks for a password on a terminal nobody reads, `ssh` without `BatchMode` asks the same, and editors, pagers, `top`, REPLs and `docker run -it` wait for keystrokes.

These are refused **in the background as well**, unlike a delay. A background job has no stdin, so an interactive command there hangs silently: it never settles, so it never notifies, and the agent waits for a completion notice that cannot arrive.

| Refused | Allowed by the flag that removes the prompt |
| --- | --- |
| `sudo …`, `ssh host …`, `scp`, `sftp` | `sudo -n`, `ssh -o BatchMode=yes`, `ssh -T` |
| `less`, `more`, `man`, `vi`/`vim`/`nano`/`emacs`, `top`, `htop` | `less -F`, `man -P cat`, `emacs --batch`, `top -b` |
| bare `node`, `python`, `irb`, `psql`, `mysql` | `node script.mjs`, `node -e`, `python setup.py`, `python -c`, `psql -c`, `psql -f` |
| `rm -i`, `cp -i`, `mv -i` | `rm file`, `rm -rf build` |
| `docker run -it`, `docker exec -it` | `docker run -d`, `docker exec box ls` |

`-o` on `ssh`/`scp`/`sftp` is not a blanket exemption: it only passes a setting through, so `ssh -o ConnectTimeout=5 host` still asks for a password and `-o StrictHostKeyChecking=no` still asks about the host key. Only `-o BatchMode=yes` (joined or separate) turns the prompt off; `-T` alone disables the pseudo-terminal.

A wrapper that only passes the terminal through does not hide the prompt behind it. `nohup`, `time`, `nice`, `stdbuf`, `command`, `exec` and `env` are stepped over — each with the options it consumes — so `nohup sudo apt update`, `nice -n 10 sudo apt update` and `env ssh host uptime` are refused. `sudo` stops the walk because it prompts itself, unless it carries `-n` or `--non-interactive`: then it has declared it will not prompt, and the command behind it is the one that waits, so `sudo -n vim notes.txt` is refused while `sudo -n apt-get update` is not.

`man` is refused unless it was told to send its page to a program that just prints: `man -P cat ls` and `man --pager=cat ls` return, `man --pager=less ls` still waits.

An interpreter given a script argument runs a file and exits, so it is allowed; a database client given a name instead connects and waits, so `psql mydb` is refused while `psql -c "…" mydb` is not.

## The rule in the system prompt

Enforcement alone costs a round trip on every mistake, so the plugin also adds one short section to the system prompt with `ctx.systemPrompt.section()`, naming the same shapes and the alternative before the model acts. It is capped at 420 characters by a test, because a prompt section is paid on every request of every session — an earlier version of this idea in another guard plugin grew to 3012 characters, roughly seven times the largest official tool section.

The seam is optional: a host without `systemPrompt` keeps full enforcement and loses only the hint, and a `section()` that throws is caught so the guard still mounts. The section comes down with the guard on unload. The section's `order` is anchored on the host's `TOOL_JOBS` placement (just after the last tool section), falling back to a fixed 1601 when the host does not answer — `section()` throws on a non-finite `order`, so omitting it is not a fallback, and an earlier version that anchored on a key the host does not have was silently never registered on any host. The test suite now stubs the host's real contract (`undefined` for unknown names, throw on non-finite) to pin this.

## What the refusal says

Each refusal names a *direction* to try next, chosen by the *kind* the rule decided on — a fixed delay, a polling loop, a follower, a server, a watch, a ping, a wait ceiling, or an interactive command. The kind is recorded where the rule fires, not re-read from the sentence afterwards: guidance used to be selected with `reason.includes('watch')` and five similar substring tests, so rewording a refusal silently dropped it into the generic advice while the tests, asserting the same sentence's final text, kept passing. A kind with no branch falls back to the generic line, and a test fails if any kind is added without one.

It deliberately does not name a replacement command. The guard sees one command and no context: a `sleep 300` may be waiting for a process, waiting for a service to come up, or may be padding that does not belong, and those three need different fixes. A concrete rewrite would be wrong in two of them, and a wrong instruction is worse than a general one because the agent follows it and then fails.

The third refusal in a mount adds one sentence saying so, because by then the agent is usually rephrasing the same intent rather than changing the approach. The count only advances on refusals: allowed calls, `run_in_background` calls and the other bounded waits do not consume it.

Measured on 88 blocked commands replayed from a session archive, the longer message costs about 55 extra tokens per refusal (52 → 107), or roughly 4.8k tokens over the whole corpus. That is below the noise floor of a real session, which is why the trade was taken; the counter sentence adds 130 more tokens each time it appears.

## What it leaves alone

- `run_in_background: true` — the command is meant to outlive the step.
- A non-empty `script_path` — the contents are not part of this call and are not read.
- Tools other than `bash`, `pwsh`, `pwsh_persistent`, `shell`, and `ops_bash`, apart from the two bounded wait tools. `bash` and `pwsh` also cover the persistent variants, which register under the same names and take no `run_in_background`. `ops_bash` comes from the separate [dsh-ops](https://www.npmjs.com/package/dsh-ops) package; `pwsh_persistent` and `shell` are not registered by any shipped package. All three names are kept for profiles that do install a matching tool and never match otherwise.
- Anything the detector throws on. Every path fails open: a guard bug must never block an unrelated command. The failure is logged through `ctx.logger.warn` so a broken detector does not look like a working guard. Refusal logging is bounded: at most 100 lines per mount and at most one line per second, with the count of suppressed lines reported on the next line that is written. A guard firing in a loop cannot flood the session log.

It is hygiene, not a security boundary. Destructive-command analysis stays with a dedicated tool such as cc-safety-net, which parses shell structure far more thoroughly than this package tries to.

## Install

```sh
dsh plugin --profile <name> add dsh-sleep-guard
```

`dsh plugin` forwards to pnpm, so pnpm has to be on `PATH`. Add `dsh-sleep-guard` to `dsh.profile.bundles` in the profile's `package.json` if the command does not do it for you, then restart DeepSeek Harness — an installed package only loads a fresh JavaScript module generation on restart.

To work on the source instead, clone it next to the profile and link it:

```sh
git clone https://github.com/guagua159/dsh-sleep-guard ~/.dsh/local-plugins/dsh-sleep-guard
```

```json
{ "dependencies": { "dsh-sleep-guard": "link:../../local-plugins/dsh-sleep-guard" } }
```

The path in `link:` is relative to the profile directory; adjust the number of `..` segments if you cloned elsewhere. Link rather than copy: a `link:` dependency points at the one checkout, so edits and `git pull` are picked up, while `file:` would install a second copy that nothing keeps in sync.

## Configure

Six values are adjustable from the patch layer; each keeps its shipped default when omitted, and a malformed value falls back to it rather than disabling the guard.

```yaml
- insert:
    - id: sleep-guard
      name: dsh-sleep-guard
      config:
        minSeconds: 60                                    # default 20
        maxWaitMs: 600000                                 # default 300000
        pollRepeat: 5                                     # default 8; 0 disables polling detection
        pollWindowMs: 60000                               # default 120000
        shellTools: ['bash', 'pwsh', 'shell']             # default: bash, pwsh, pwsh_persistent, shell, ops_bash
        scriptPathTools: ['script_runner']                # default: none
```

`minSeconds` is the shortest foreground delay worth refusing. `maxWaitMs` is the longest single blocking wait allowed, in milliseconds, for `job_output({ wait: true })` and `wait_agent`. `pollRepeat` and `pollWindowMs` bound polling; `pollRepeat: 0` turns that check off. `shellTools` replaces — not extends — the built-in list, so name every tool that carries a `command` argument in your profile. `scriptPathTools` names the tools whose `command` is a path to a script file rather than a command line; a call to one of those carrying a non-empty `script_path` is excused, because the text that runs is not in this call. It is empty by default: no shipped shell tool declares `script_path`, and since the host accepts undeclared arguments, trusting the property alone would let any caller switch the guard off for one call. The settings are read once when the row mounts, so a change takes effect after a restart.

## Limits

Detection is pattern-based, not a shell parser. These forms are still **not**
refused, because the command that runs is not in the call:

```sh
bash wait.sh                 # script file contents are not read
powershell -File wait.ps1
powershell -EncodedCommand <base64>
$c = "Start-Sleep 300"; Invoke-Expression $c
& ([scriptblock]::Create("Start-Sleep 300"))
xargs sleep 300
x=$(sleep 300)               # substitution inside an assignment is not read
`sleep 300`
nc -l 8080                   # a listener has no end
curl https://slow.example    # no ceiling at all
git clone <huge repo>
gh auth login                # interactive login flows
```

Dynamic text (variables, `-EncodedCommand`, `[scriptblock]::Create`, `xargs`),
script files, listeners, unbounded transfers and interactive login flows need a
real parser, evaluation, or the file contents the host does not pass to a guard.
They are documented rather than guessed at. Refusing every `curl` would cost
more than it saves, so only an explicit long ceiling (`curl --max-time 600`,
`wget -T 600`) is refused.

What this fork covers beyond the per-segment rules: `bash -c "…"`, `cmd /c` and
its `/d /q /s` forms, `node -e` (multi-line and `--eval=`), `python -c`,
`iex` / `Invoke-Expression` / `eval` at the start of a segment, `{ … }` / `( … )`
/ `(…)` / `$(…)` / `if … then … fi` blocks, `docker|podman|nerdctl exec|run`,
`docker compose exec`, `kubectl exec`, `wsl`, `npm exec --` / `pnpm dlx --`,
`Get-Content -Wait`, `Wait-Event`, `Read-Host` / `Get-Credential` /
`Enter-PSSession` / `ftp` / `telnet` / `pause` / `more.com` / `Out-Host -Paging`
/ `[Console]::ReadLine()`, `bash -i` / `pwsh -NoExit` / `cmd /k` (only before a
script name), `timeout -k N DURATION` / `timeout -s SIG`, `Receive-Job -Wait`, and
`curl --max-time` / `wget -T`.

A command inside the `Start-Job { … }` / `Start-ThreadJob { … }` block is
background work for the passes that walk into it (interpreter recursion and the
per-segment rules), the same way the loop pass already treated it. The
whole-text `Start-Sleep` / `WaitForExit` rules still refuse `Start-Job {
Start-Sleep 300 }`: they cannot tell which block a match belongs to. An argument
evaluated before the block (`Start-Job -ArgumentList (bash -c …)`) is foreground
and refused, and `Receive-Job -Wait` joins the job back into the foreground. A
scriptblock literal (`$sb = { iex 'Start-Sleep 300' }`) is still read as a
command and refused: the text cannot tell a literal from a block that runs, and
that is the fail-closed direction.

A `for`/`while`/`until` loop **is** covered, because its delay is spelled out in the loop header and body even when the `;` separators split it. A loop is only measured by the `sleep` calls inside it: a loop whose body runs a slow external program (`for i in 1 2 3 4 5 6; do ./bench.exe; done`) is not refused, since nothing in the text says how long that program takes.

Two further bounds apply, both failing open. The leading-option scan for persistent shells stops at the first value-taking option, so `bash --rcfile f -i` is allowed: guessing where an option's value ends would refuse ordinary calls. A `Start-Job` body is found by brace matching on the raw text, so a `}` inside a quoted string in the body can close the span early; that shape is contrived and errs toward a refusal, not a missed sleep. A command longer than 64 KiB is analyzed only up to that cut, since real calls average a few hundred characters and scanning a megabyte costs milliseconds per tool call. A heredoc with no terminator swallows the lines after it in real shells too, so `echo hi << x` followed by `sleep 300` is allowed: bash treats the sleep as file content. The loop pass reads at most 64 loop heads and needs a `done` to be present at all, so a generated blob of unbalanced heads is left unanalysed rather than scanned to the last byte.

`tail -f --pid=N` is refused on purpose: it ends only when the watched process exits, which may be never or an hour from now.

## 本 fork 的补丁（1.12.2）

保留上游全部规则与测试，只补等待判定的缺口。`node test/test.mjs` 现在 701 例全绿；原有 495 例中有 3 例按 P1-4 的规则改判为拒绝（见下），其余原样通过。

| 编号 | 缺口 | 改动 |
| --- | --- | --- |
| P0-1 | PowerShell 的 `for(…) { Start-Sleep 8 }` 不乘算，327 秒的轮询被放行 | `src/rules/delay.js` 新增 `powerShellLoopReason`：读 `for` / `while` / `foreach` / `do…while` / `1..N \| ForEach-Object` 的花括号体，把 `Start-Sleep` 求和后乘迭代数；`while ($true)` / `for (;;)` 直接拒绝；`Start-Job { … }` 内的循环按后台放行 |
| P1-4 | `-Timeout` / `WaitForExit(N)` / `ping -n N` 只看有没有值，不看值多大 | 数值与阈值比较：`Wait-Process -Timeout 600`、`WaitForExit(600000)`、`ping -n 600` 现在拒绝；`-Timeout 5` / `WaitForExit(5000)` / `ping -n 4` 仍放行。因此原测试里 `Wait-Process -Timeout 60`、`Wait-Process -Timeout:30`、`$proc.WaitForExit(30000)` 三例改为拒绝 |
| P1-5 | 引号里的解释器命令完全隐身 | `index.js` 在 `prepare()` 之前抽取 `pwsh -Command` / `cmd /c` / `bash -c` / `node -e` / `python -c` 的内层文本并递归判定（深度 2、总长 64 KiB）；`node -e` 另读 `setTimeout(…, N)`，`python -c` 另读 `time.sleep(N)` 与 `while True:`；只跟随引号外（或带引号的可执行文件路径）的解释器调用，注释里的调用不算，`git commit -m "bash -c 'sleep 300'"` 仍是文本；每层内层参数最多读 8 KiB，原文先截到 64 KiB |
| P0-3 | `wait_agent` 的拒绝文案教模型去读 job、或用更小的 timeout 重试 | `wait_agent` 的拒绝改为「结束回合，子代理完成通知会开下一轮；不要用更小的 timeout 重试」，不再提 `job_output({ wait: false })` |

`timeout /t 300`（Windows 暂停）与 `timeout 300 cmd`（POSIX 上限）也按秒数判定。

### 第二轮：无界挂起补漏（1.12.2）

上一轮之后仍可廉价绕过的 13 类形状，全部补上；新增 114 例（含误伤回归），701 例全绿。

| 组 | 缺口 | 改动 |
| --- | --- | --- |
| 解释器参数 | `iex` / `Invoke-Expression` / `eval` 的位置参数；`cmd /d /c`（`/c` 不是第一个 token）；跨行引号里的 `node -e` / `python -c` / `pwsh -Command` 只读到第一个换行；`node --eval=…` | `INTERPRETER_CALL` 增加三个词；`iex`/`eval` 只在段首算调用（`echo eval 'sleep 300'` 仍放行），段首判定用一次前向游标保持线性；`cmd` 旗标改为 `(?:^\|\s)(?:\/c\|\/\/c)`；读参数时把落在引号内的换行延长到引号结束（上限 8 次）；`node` 接受 `--eval=`；`Start-Job { … }` 内的调用按后台跳过 |
| wrapper / launcher | `docker exec c sleep 300`、`docker run --rm alpine sleep 300`、`kubectl exec pod -- sleep 300`、`wsl sleep 300`、`docker compose … exec`、`npm exec -- sleep 300`、`pnpm dlx -- sleep 300`、`{ … }` / `( … )` / `(…)` / `$(…)` / `if … then` | `src/parse.js` 新增 `containerCommand`：跳过容器/镜像名与取值选项，`-d`/`--detach` 直接放行；包管理器用 `skipLauncherOptions` 吃掉 `--`；`commandOf` 跳过 `if/then/else/elif/!` 与段首的 `{`/`(`/`$(`；`basename` 去掉 `.com` |
| follow / 交互 / 等待 | `Get-Content -Wait`；`Read-Host`/`Get-Credential`/`Enter-PSSession`/`ftp`/`telnet`/`pause`/`more.com`/`Out-Host -Paging`/`[Console]::ReadLine()`；`bash -i`/`pwsh -NoExit`/`cmd /k`；`timeout -k 5 600`；`Wait-Event`；`curl --max-time 600`/`wget -T 600` | `index.js` 增加 `Get-Content`/`gc -Wait`（`-Wait:$false` 放行）与 `transferSeconds`；`delay.js` 的 `timeoutSeconds` 跳过 `-k/-s` 的值，`processWaitReason` 增加 `Wait-Event`；`interactive.js` 补名单、`Out-Host -Paging`、`PERSISTENT_SHELLS`（只看脚本名之前的前置选项，`/` 只对 `cmd` 算选项）；`processWaitReason` 增加 `Receive-Job -Wait`；`[Console]::Read*` 用一次正则整段判定 |

## Test

```sh
node test/test.mjs
```

495 cases across detection, guard exemptions, interactive commands, polling bounds, prompt bounds, config handling, blocked-wait bounds, loop bounds, refusal guidance, logging bounds, per-agent state, detector cost bounds, the prompt-section contract, the kind-to-guidance contract, and a false-positive watch list; exit code 0 means all pass. This fork brings it to 701. `test/ab.mjs` measures the foreground-versus-background wall-clock difference and the detector's own per-call cost.
## License

MIT
