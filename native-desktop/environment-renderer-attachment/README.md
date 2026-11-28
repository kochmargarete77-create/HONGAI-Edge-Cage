# HONG AI · 官方 Electron Renderer 公共接入探针

签名核验器仅从项目内两个明确布局加载：本地 `native-capability-audit/audit_macos_app.py` 或发布仓库 `environment-capabilities/audit_macos_app.py`。不搜索用户目录、不接受环境变量指定的替代验证器；缺少模块时返回固定失败，不降级跳过验签。

本目录的 `mac_ci_probe.py` 仅负责**一次性 GitHub-hosted Mac CI**里的官方签名应用启动、临时调试端口核验和精确测试进程清理。它不执行 CDP、脚本注入、身份改写、页面读取或账号操作，不是客户安装器，禁止在本机或客户账户运行。

Electron [公开支持 remote-debugging-port](https://www.electronjs.org/docs/latest/api/command-line-switches/)，但也明确不支持的开关可被忽略，应用可以自行移除开关。本工具不假定官方 Claude 保留这些能力。本轮仅传 `--remote-debugging-port=<随机高端口>`，不再附加 `user-data-dir`、`remote-debugging-address` 或要求私有的 `DevToolsActivePort` 文件。必须另用 lsof 验证实际监听仅为自有的 `127.0.0.1`，才输出 ready。不可用即明确失败，不调整应用签名、安全设置或换用其他方式强行打开调试。

## 冻结的控制接口

```bash
PYTHONDONTWRITEBYTECODE=1 python3 native-renderer-attachment/mac_ci_probe.py \
  "/approved/official-fixture/Claude.app" "$RUNNER_TEMP/new-unique-session"
```

必须同时满足 `sys.platform=darwin`、`GITHUB_ACTIONS=true`、`RUNNER_OS=macOS`、`RUNNER_ENVIRONMENT=github-hosted`。新的 session 父目录必须已存在且在真实解析的 RUNNER_TEMP 内，session 本身必须不存在。缺任何条件拒绝，不在本地启动应用。调用前拒绝已有 Claude/Helper 进程和已知默认 Claude、Claude-Data、官方 container 资料目录；只检查存在性，不读取里面内容。

先验官方 bundle/Team 签名，再在本轮 session 内使用 Mac CI 已有 `/usr/bin/clang` 编译自有 `mac_launch_workspace.m`，仅对这个自有 broker 做 ad-hoc 完整性签名。**官方应用不改签、不改文件**。broker 使用公开 `NSWorkspace openApplicationAtURL` 和 `NSWorkspaceOpenConfiguration`，请求新的应用实例并禁止替换成其他 URL 的既有实例；只传上面的单个公开调试参数。HOME 保持正常用户值，使用本轮启动前从未存在的默认资料目录，仅 TMPDIR 指向本轮私有临时目录。默认资料在应用启动后允许正常创建；不读取其内容、不删除、不回退使用任何已存在资料。该实验只适用于本轮即销毁的一次性 CI 用户，不能作为客户环境启动方式。

在 49152–65535 中预选随机端口，通过本地 loopback bind 和有界 lsof 检查启动前无监听；激活前再检查一次。端口分配存在正常的释放/激活时间窗，因此启动后必须重新证明实际监听身份。回调核对 `NSRunningApplication` 的 executableURL 与 bundleURL 是否对应原验签应用，只返回它的真实 PID、匹配布尔值和 launchDate 毫秒。Python 再核启动时间窗和 ps 启动身份；broker 的 PID/退出码从来不作为应用 PID/退出码。回调成功只是激活证据，随后仍须该预选端口的唯一监听为自有127.0.0.1、并属于本轮应用 PID 或已确认的其 bundle 内子进程，才会 ready。不会导航、读取页面、读取 cookies/tokens、修改 Wi-Fi/TUN/DNS/系统代理或重启。

stdout 是 JSON Lines，仅有以下记录：

```json
{"type":"ready","port":54321,"pid":123,"signatureVerified":true,"profileIsolationVerified":false,"freshCiProfileVerified":true,"profileMode":"FRESH_GITHUB_CI_USER_DEFAULT","disposableCiOnly":true,"loopbackListenerVerified":true}
{"type":"finished","code":"OWNED_TEST_PROCESSES_STOPPED"}
```

错误为 `{"type":"error","code":"固定代码"}`，退出码 2。终态成功退出码 0。stdin 发送 `stop`、`{"action":"stop"}` 或关闭 stdin（EOF）结束；不要发送任意命令、页面内容或凭据。总生命周期 90 秒；未建立端口或达到生命周期上限均失败。调用方必须等终态，不能仅收到 ready 就将整个探针判为通过。

## 无参数启动基线（独立 CI 对照）

```bash
PYTHONDONTWRITEBYTECODE=1 python3 native-renderer-attachment/mac_ci_probe.py \
  --startup-baseline "/approved/official-fixture/Claude.app" "$RUNNER_TEMP/new-baseline-session"
```

该模式保留相同的 CI 限定、官方验签、NSWorkspace 配置、正常 HOME/TMPDIR、默认资料不存在前检与精确清理；唯一实验变量是 broker 向官方应用传入 `arguments=[]`。它不选择端口、不调用 lsof、不打开 CDP，也不读取任何默认资料内容。新的默认资料允许正常创建。必须在另一个全新运行器 job 运行带调试参数的对照，不在同一用户先后运行两种模式，不清理或复用前一轮资料。

使用 monotonic 计时，观察同一已验签官方入口对应的新 root PID 和启动身份至少30秒，每轮仅跟踪已核验父子关系中的 bundle 子进程，不做页面或功能性检查。root 提前消失则本轮不通过；若出现无法归属的同一主可执行文件的新 PID，报 `PROCESS_HANDOFF_UNRESOLVED`，不把新 PID 自动认作本轮进程，也不结束它。该类未归属进程存在时 `cleanupVerified=false`，保留 handoff 错误及真实的 PID 终止证据，真实 exitCode/signal 仍未知。

完成30秒后输出：

```json
{"type":"ready","startupBaselineOnly":true,"signatureVerified":true,"pid":123,"startupObservedSeconds":30,"stableOfficialProcessObserved":true,"loopbackListenerVerified":false}
```

此 ready 只证明该观察窗的进程存活，不代表应用登录、界面、网络、调试接口或任何环境模型接入成功。它没有 `port`。随后仍等待 `stop`/EOF 并核验清理，激活后的总控制界限仍为90秒；不能收到 ready 后直接杀 helper。终态包含 `startupBaselineOnly` 与 `startupObservedSeconds`；完整30秒未完成时后者为0，不能当作完成证据。构建/验签所需时间另受各自有限超时约束，调用方的 ready 超时须覆盖构建和30秒观察。

A（无参数）也退出只说明 CI 基线未建立；A 存活而 B（调试参数）退出只能记录参数与启动失败有关；B 存活却无监听只能记录未观察到公开调试端口。无明确应用证据时均不能声称“开关被禁用”。原两位置参数的调试探针保持原行为。

## 证据范围

控制管道的 stop/EOF 在 ready 前也生效：入口、每个构建步骤之间、请求激活之前、等待端口的每轮均非阻塞检查；尚未 ready 即取消时明确返回 `CI_PROBE_CANCELLED_BEFORE_READY` 并清理已核验测试进程，不等待90秒自然超时。已经开始的单次受限编译/验签/NSWorkspace请求会先在各自超时内收敛；不会把控制输入转发给官方应用。

当前终态包含固定阶段 `phase`、`startupMethod=PUBLIC_NS_WORKSPACE`、`cleanupVerified` 和 `processExit`。公开 NSWorkspace 不提供非子应用的退出码/信号；此时只记 PID 是否已消失（terminationObserved），exitCode/signal 保持 null，明确 `NSWORKSPACE_PID_LIVENESS_NO_EXIT_STATUS`。此前 DIRECT_VERIFIED_EXECUTABLE 历史版本的负返回值 -5 才能证明其子应用 SIGTRAP；不把 broker 成功退出0或内部存活哨兵当成应用正常退出。

当前 NSWorkspace 路线无法取得官方应用 stdout/stderr，`startupDiagnostics` 因此明确 `OFFICIAL_STDIO_NOT_OBSERVED_VIA_NS_WORKSPACE`，不把未知日志记成0字节或猜作 unsupported。此前直接启动路线的16 KiB内存分类器与纯测试保留作诊断历史：只输出明确pattern分类和字节数，不导出原文、不由exit1猜根因。本轮 broker 控制通道最多4096字节，只含固定码/PID/匹配布尔值/启动时刻，不含profile、URL或原始NSError描述。

- 端口为本轮预选随机高端口，不读取任何默认资料文件或 `DevToolsActivePort`。lsof 必须显示该端口唯一监听为本轮已记录身份的 IPv4 loopback；监听0.0.0.0、IPv6、外部地址、外国进程或重复监听均拒绝。
- `freshCiProfileVerified` 的范围是**一次性 GitHub-hosted CI + 激活前已知默认目录不存在 + 未有Claude/Helper进程**。它不证明未知存储位置或 Keychain 为空，不属于独立 profile 隔离，因此 `profileIsolationVerified=false` 必须保留。正常创建默认目录不是失败；这正是本轮与此前临时 profile 实验的区别，不可沿用此前的隔离通过结论。
- 不读取登录态或页面，但原版应用首次启动仍可能自行进行未认证联网。本 helper 不拦截它，也不能宣称生产服务完全零接触。它本身仅使用 ps/lsof/codesign 的有界只读命令；不捕获网络请求或 TLS。
- 调试端口尚未建立不等于无网络、完整模拟或 vendor provider 已接通。此接口最多为调用方提供**自有一次性 CI 实例**的公共调试入口；CDP、renderer 范围和原生读取范围必须单列验证。
- 不运行全局 pkill，不结束其他 Claude/远控/Clash 进程。只记录已验证回调 PID/启动身份以及能建立父子关系的 bundle 内后续测试进程；相同路径或进程组不能单独授权结束无关实例。停止前复核 PID 启动时间，先 TERM 后 KILL。若同 bundle 仍有无法归属的进程，不杀它且不能输出已验证清理。ps 路径和启动身份只在内存中使用，不写入证据。
- 自有 session 文件上限检查为 256 MiB/4096项；默认应用资料仅检查激活前的存在性，不读取其内容，也不声称限制了默认资料容量。session 和默认资料均不上传，CI 结束销毁运行器；helper不删除任何用户目录。只归档调用方生成的脱敏结论。

## 纯测试

LaunchServices失败时仅额外保留 `launchServicesError` 的公开错误域枚举与有界数字错误码；不输出 NSError localizedDescription。Mac CI 需要现成 Apple clang/AppKit SDK 来构建这个一次性broker；它不属于客户侧安装依赖，不触发下载/安装Xcode。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s native-renderer-attachment -p test_mac_ci_probe.py -v
```

所有单元测试仅使用固定进程/端口文本和临时普通文件，明确不启动 Claude。Windows 本机可跑这些纯测试；本地命令会在启动前被 CI 门槛拒绝。实际能力是否存在只能由四类原生 Mac CI 的官方应用启动结果确认。

## Windows 独立正常启动基线

```powershell
powershell.exe -NoProfile -NonInteractive -File native-renderer-attachment/windows_ci_probe.ps1 -StartupBaseline -SessionDirectory "$env:RUNNER_TEMP\new-baseline-session"
```

仅适用于一次性 GitHub-hosted Windows CI。此显式模式使用同一已验签注册包的公开
AppModel 激活，`arguments` 为明确空字符串；不选端口、不带调试开关、不读 CDP，
也不读取根进程 argv。已知默认资料在启动前必须不存在；新默认资料允许正常创建，
不读内容、不删除。既有交互客户端/未知同包进程仍拒绝，只有按实际 manifest、SCM
PID 关联和签名共同确认的非交互服务可保持运行，永不纳入 probe owner 或清理名单。

返回的新官方 root PID 必须通过映像/包身份/签名/创建时间检查，并持有同一 PID 的
限查询同步句柄。以该句柄的等待状态确认至少30秒存活；不换 PID、不把 broker 或
服务进程当官方交互进程。早退明确报 `OFFICIAL_BASELINE_PROCESS_EXITED`，自然退出码
保存在 `windows-official-process-lifetime.json`；259 也根据句柄等待状态区分，不误当存活。

完整观察后 ready 为：

```json
{"type":"ready","startupBaselineOnly":true,"signatureVerified":true,"pid":123,"startupObservedSeconds":30,"stableOfficialProcessObserved":true,"loopbackListenerVerified":false}
```

该 ready 只证明所选同一官方进程的30秒存活，不证明 UI、登录、MCP、网络或环境模型
消费。随后仍须 stop/EOF 和精确清理；不应在收到 ready 后直接杀 helper。默认控制
总时限仍为120秒、最大180秒；基线模式要求至少35秒预算。终态标注 baseline 与实际
完成秒数，未完成时为0。正常基线和原调试端口模式应分别使用全新 CI job、同一官方包
SHA，不能清理资料后在同一用户上拼成配对结果。未加 `-StartupBaseline` 的原模式仍只
使用单个公开调试端口参数，维持原有所有权/回环门槛。

Windows 的 `windows_lifetime_fixture.ps1 -ApprovedTestRoot <明确测试目录>` 仅运行
自有短命 PowerShell 子进程，验证句柄存活/自然退出码、未知状态、基线拒绝条件与
基线不读取调试参数。它不启动 Claude；不能用该 fixture 证明官方30秒基线已通过。
