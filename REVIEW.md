# 审查与验收记录（fork 1.12.1 / 1.12.2）

本 fork 只补 HANDOFF 第 4 节的等待判定缺口，规则与测试沿用上游。下面的记录是上传前的
独立性审查与实测证据。

## 基线与提交

| 项 | 值 |
| --- | --- |
| 上游 | guagua159/dsh-sleep-guard（MIT），原样导入 commit `fe9c16ea30962e24a4acc7760c495ebc951b5c09`（1.12.0） |
| 本 fork 分支 | `fix/wait-policy-p0p1` |
| 补丁提交 | `7ca7e31` P0-1/P1-4/P1-5/P0-3 → `6f4b995` 第一轮审查修复 → `2e7b4e2` 第二轮审查修复 |
| 宿主 | DSH `0.2.2-rc.5`，Node `v24.19.0`，Windows 10.0.26200 |
| 测试 | `node test/test.mjs`：587 例全绿（上游 495 例；其中 3 例按 P1-4 有意改判，见下） |

审查基线用 `git diff fe9c16e..HEAD` 即可复现。

## 发布

| 项 | 值 |
| --- | --- |
| fork | https://github.com/sssdex/dsh-sleep-guard |
| 分支 | `fix/wait-policy-p0p1` |
| 补丁提交 | `7ca7e31`、`6f4b995`、`2e7b4e2` |
| 审查记录提交 | 本文件所在提交（分支头） |
| upstream remote | https://github.com/guagua159/dsh-sleep-guard |

未向上游开 PR（按约定，用户明确要求时才开）。

## 审查协议

实现者不自审。改动完成、测试全绿后，用独立 `general-purpose` 子代理审查两轮以上（同一
子代理、保留上下文），只报「大问题」：P0/P1 未达成、误伤、与宿主 API 不兼容、旧测试
回归、ReDoS/无界状态、动了无关规则或 node_modules、许可证被破坏。

审查者提示词（摘要）：

```text
你是独立代码审查者，只审大问题，不看风格。实现者不会改你的文件，你也不要改。
仓库：D:\DeepSeek-Workspace\dsh-sleep-guard（基线 upstream @fe9c16e），
      D:\DeepSeek-Workspace\dsh-wait-guard（基线 upstream @7995ba8）。
目标：堵住 HANDOFF.md 第 4 节的 P0/P1 缺口，且不误伤正常工作。
请检查：1) 每个 P0 是否真能拦住给定真实命令（自己写脚本复现，不要只读代码）；
2) 是否引入误伤（sleep 5、python -m pytest、npm test、4 个已完成 job 的 job_output、
   后台 Start-Job 循环、Wait-Process -Timeout 5、ping -n 4 等）；
3) 是否兼容 DSH 0.2.2-rc.5（tools.guard / pre-execute / post-execute / exec.parent /
   jobs.get / wait_agent 参数）；4) 旧测试是否全绿、有没有别的用例被改判定；
5) 是否有 ReDoS、无界 Map、异常路径 fail-open 失效、递归无界；
6) 是否只改本地 fork，没动 node_modules，LICENSE 保留。
输出：第一行 PASS 或 BLOCK；BLOCK 只列大问题（文件:行、影响、最小修法）。
```

## 审查结果

### 第一轮：BLOCK（6 条，均在 sleep-guard）

| # | 问题 | 修复 | 提交 |
| --- | --- | --- | --- |
| 1 | `INTERPRETER_CALL` 的 `[^\n]*` 吃掉整行，同一行第二个解释器调用（`sh -c "true"; bash -c "sleep 300"`）被漏 | 匹配只到解释器词（lookahead），每次 `lastIndex` 重起到词后 | `6f4b995` |
| 2 | 引号包住解释器路径（`"C:\Windows\System32\cmd.exe" /c timeout /t 300`）整条规则失效 | `isExecutablePath`：整词、以 `.exe/.cmd/.bat/.ps1` 结尾的引号段仍按解释器处理 | `6f4b995` |
| 3 | 循环体里 `Start-Job { Start-Sleep 8 }` 的 sleep 被乘算（HANDOFF 明文要求按后台放行） | `withoutDetached` 先挖掉 `Start-Job/Start-ThreadJob { … }` 段再求和 | `6f4b995` |
| 4 | 注释里的解释器命令被当成调用（`# bash -c "sleep 300"`） | `scanStructure` 一次扫描同时记录引号段与注释段，落在注释内的匹配跳过 | `6f4b995` |
| 5 | `@(1..60) \| ForEach-Object {…}` 与倒计数 `for($i=40;$i -gt 0;$i--)` 漏判 | `PS_PIPE_LOOP` 接受 `@(`；`psIterations` 读「起点到上/下界的距离」 | `6f4b995` |
| 6 | 解释器 pass 读未截断的原文，且 `inQuotes` 每个匹配遍历所有区间（420 KB → 2.5 s） | 原文先截 64 KiB；区间查找改有序游标 | `6f4b995` |

### 第二轮：BLOCK（3 条，均为第一轮修复引入）

| # | 问题 | 修复 | 提交 |
| --- | --- | --- | --- |
| 1 | heredoc / here-string 正文被当命令（写脚本时正文里的 `bash -c "sleep 300"` 被拒） | 截断后先 `dropHeredocs(dropHereStrings(…))`，索引全部基于掩码文本 | `2e7b4e2` |
| 2 | `isExecutablePath` 每个匹配复制整段引号内容（64 KiB → 1.3 s） | 同一区间只判定一次（`checkedQuote`/`quoteAllows`） | `2e7b4e2` |
| 3 | `withoutDetached` 每个 `Start-Job` 重扫 16 KiB（20.8 KB 病态输入 → 2.2 s） | `detachedSpans` 一次遍历建括号表，每头 O(1) 取闭合位置；头数受预算限制 | `2e7b4e2` |

附带收紧：解释器词后若不是 `-`/`/` 开头的 flag 就不切参数，整段参数总量 64 KiB 预算。

### 第三轮：PASS

审查者原文（节选）：

> # PASS
>
> 三条均实测关闭（我自己复跑，不看 diff 结论）：
> 1 heredoc/here-string 正文 … 全部 ALLOW
> 2 `isExecutablePath` O(n²) `echo "` + `sh `×n … 8K→2ms、32K→2ms、64K→1.6ms（原 1306ms）
> 3 `withoutDetached` O(头×Job×16K) … 20.8K→18ms、37.6K→16ms（原 2194/2661ms）
>
> 掩码与索引自洽（逐项验过，都是 BLOCK）：正文之后恢复成命令、多个 heredoc 连续、
> 正文里带未闭合引号不再吞掉后面的真调用、打开行上的调用仍算。
> flag 前置检查没漏真实形状（`cmd /c`、`python -u -c`、`python -3.9 -c`、`sh -lc`、
> `bash --noprofile -c`、`powershell.exe -NoLogo -Command`、路径引号、`sudo/env/timeout/
> docker exec/wsl` 包裹）……
> `detachedSpans` 在嵌套/不平衡输入下正确……
> 无新增长路径：64 KiB 各类病态输入最慢 12.3ms。
> 测试与判定：sleep-guard 587/587、wait-guard 48/48、`_accept.mjs` 28/28；
> test 删除行只有 P1-4 那 3 条；仓库干净、无 node_modules、LICENSE 在。

审查者另列了三条既有边界（三轮行为一致，不属本次范围）：多行 `node -e "…"`（参数读到
行尾为止）、`node --eval=…`、`cmd /d /c`。

## 验收矩阵

### 纯函数（`node D:\zcode文件\dsh-wait-guards\_accept.mjs`，28/28）

| 输入 | 结果 |
| --- | --- |
| 327 秒 PowerShell 轮询原命令 | `a PowerShell loop holding 320s in the foreground (40 x 8s)` |
| `for($i=0;$i -lt 3;$i++){ Start-Sleep -Seconds 10 }` | `30s in the foreground (3 x 10s)` |
| `for($i=0;$i -lt 3;$i++){ Get-Date }` | 放行 |
| `pwsh -Command "Start-Sleep -Seconds 300"` | `a 5m foreground sleep` |
| `node -e "setTimeout(()=>{},300000)"` | `a 5m setTimeout in a node -e program` |
| `python -c "import time; time.sleep(300)"` | `a 5m time.sleep in a python program` |
| `Wait-Process -Timeout 600` | `a 10m process wait` |
| `$p.WaitForExit(600000)` | `a WaitForExit(600000) that can hold the turn for 10m` |
| `ping -n 600 127.0.0.1` | `a ping sending 600 packets, about 10m` |
| `sleep 5` / `Start-Sleep -Seconds 5` | 放行 |
| `python -m pytest` / `npm test` | 放行 |
| `waitReason('wait_agent',{timeout_ms:60000},60000)` | `null` |

### 假宿主（wait-guard 部分见另一仓库的 REVIEW.md）

sleep-guard 的 guard 用例（`test/test.mjs` 内）：`wait_agent(600000)` 拒绝且文案为
「End the turn; the subagent completion notice opens the next one. Do not retry with a
smaller timeout.」且不含 `job_output`；默认 `wait_agent()`（宿主默认 30 s）放行；命中
`maxWaitMs: 60000` 配置。

### headless 端到端（真宿主）

`dsh --profile headless --permission-mode danger-full-access --json "…"`，临时以 `link:`
挂载本包并追加与 desktop 相同的 `minSeconds: 20 / maxWaitMs: 60000`；验收后已移除，
`--dump-config | grep -c sleep-guard` = 0。

| 用例 | 结果 | session id |
| --- | --- | --- |
| 前台 `sleep 300` | `Refusing a 5m foreground sleep: it would hold the whole turn. …` | session-5114729e-0287-48e5-9976-b39613e88e98 |
| 前台 `sleep 5` | 放行，回复 `DONE` | session-3ec0a693-4a3a-4f52-a22b-deb1f493d3b9 |
| `for($i=0;$i -lt 3;$i++){ Start-Sleep -Seconds 10 }` | `Refusing a PowerShell loop holding 30s in the foreground (3 x 10s)` | session-24819368-9c8d-47b5-8f38-d9e4820a40e6 |
| `node -e "setTimeout(()=>{},300000)"` | `Refusing a 5m setTimeout in a node -e program` | session-b5340f6c-2eda-4908-9cb0-fb29ab0833f7 |
| `Wait-Process -Timeout 600` | `Refusing a 10m process wait` | session-10ff72dc-58d1-4753-bc0b-6f8ec02ac0e2 |
| 同一行两个解释器（`node -e … ; node -e …`） | 拒绝（第二轮修复后复验） | session-492b170b-36b4-4bbf-acb6-11975e70aab3 |
| 普通 `node -e "console.log(1)"` | 放行，回复 `DONE` | session-21c62e39-91a0-42c7-bfd5-ef06012837df |

按 HANDOFF 要求，327 秒原命令没有 live 跑；它只在纯函数矩阵里验证，live 用 3×10 s。

## 性能

64 KiB 病态输入（重复解释器词、重复 `Start-Sleep`、未闭合引号、`Start-Job` 泛滥、嵌套
括号、heredoc 泛滥等）实测最慢 21 ms；原始命令超过 64 KiB 时只分析前 64 KiB（与上游
`MAX_SCAN_CHARS` 一致，fail open）。

## 第二轮补漏（1.12.2）

2026-12-08，在 1.12.1 的 fork 之上继续补「能真正卡住回合」的剩余形状。基线 commit
`76278b2`（1.12.1 的文档提交），改动全部在工作区，未提交。

### 背景

独立调研子代理实测 1.12.1 仍有 13 类无界挂起可被廉价绕过：`iex`/`eval`、`cmd /d /c`、
容器/wsl 直跑、`Get-Content -Wait`、`Read-Host` 家族、`-i`/`-NoExit`/`/k`、`{ }`/`( )`/
`if-then`、跨行引号参数、`node --eval=`、`timeout -k/-s`、`Wait-Event`、显式长
`--max-time`、`npm exec --`。另有两类需要产品层解决：脚本文件内容、动态命令文本
（`-EncodedCommand`、变量、`[scriptblock]::Create`、`xargs`）。

### 改动

| 组 | 改动 | 文件 |
| --- | --- | --- |
| 解释器参数 | `iex`/`Invoke-Expression`/`eval` 段首位置参数；`cmd /d /q /s /c`、`//c`；跨行引号延长（上限 8 次）；`node --eval=`；`Start-Job { … }` 内的调用按后台跳过 | `index.js` |
| wrapper / launcher | 容器（docker/podman/nerdctl/kubectl/wsl/compose）、`npm exec --`/`pnpm dlx --`、shell 关键字、段首 `{`/`(`/`$(`、`.com` | `src/parse.js` |
| follow / 交互 / 等待 | `Get-Content -Wait`、`Wait-Event`、`Receive-Job -Wait`、`curl --max-time`/`wget -T`、`timeout -k/-s`、交互名单、持久 shell（只看脚本名前的前置选项）、`Out-Host -Paging`、`[Console]::Read*` | `index.js`、`src/rules/*.js` |
| 文档 | Limits 重写，明确仍接受的边界（脚本文件、`-EncodedCommand`、变量、`xargs`、监听器、无上限 curl、`x=$(…)`、scriptblock 字面量、引号内花括号） | `README.md` |

### 审查结果（同一子代理，保留上下文）

| 轮次 | 结论 | BLOCK |
| --- | --- | --- |
| 1 | BLOCK 3 条 | 持久 shell 把脚本自己的 `-i` 当 shell 旗标；`(sleep 300)` 仍放行；`Start-Job { iex … }` 被误拒 |
| 2 | BLOCK 3 条 | 绝对路径 `/tmp/x.sh` 被当成选项；`Start-Job … \| Receive-Job -Wait` 漏判、`-ArgumentList (…)` 误判；README 的 Start-Job 声明过宽 |
| 3 | PASS | 三条均关闭，无新大问题 |
| 4 | PASS | PASS 后仅改 `Receive-Job -Wait` 文案（新增 `receive` kind）与 README 说明，增量确认 |

审查者第三轮原话（节选，当时计数 700）：

> 三条修复均已关闭，未发现新的大问题。…… sleep-guard 700/700，误伤清单 40 条 0 误拒；
> wait-guard 54/54、_accept.mjs 28/28。…… 旧测试无删除行；无 node_modules 改动；LICENSE 在。

最后一处文案增量（`receive` kind）后为 701/701。

### 测试与性能

- `node test/test.mjs`：701/701（1.12.1 的 587 + 新增 114），误伤清单 40 条 0 误拒。
- 64 KiB 病态输入最慢约 16 ms（`Start-Job`×2000）；1 MB 命令 7 ms；n→2n 未见超线性。
- 未向上游开 PR；未推送。
