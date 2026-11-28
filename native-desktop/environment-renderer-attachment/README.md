# HONG AI · 官方 Electron Renderer 公共接入探针

签名核验器仅从项目内两个明确布局加载：本地 `native-capability-audit/audit_macos_app.py` 或发布仓库 `environment-capabilities/audit_macos_app.py`。不搜索用户目录、不接受环境变量指定的替代验证器；缺少模块时返回固定失败，不降级跳过验签。

本目录的 `mac_ci_probe.py` 仅负责**一次性 GitHub-hosted Mac CI**里的官方签名应用启动、临时调试端口核验和精确测试进程清理。它不执行 CDP、脚本注入、身份改写、页面读取或账号操作，不是客户安装器，禁止在本机或客户账户运行。

Electron [公开支持 remote-debugging-port](https://www.electronjs.org/docs/latest/api/command-line-switches/)，但也明确不支持的开关可被忽略，应用可以自行移除开关。本工具不假定官方 Claude 保留这些能力。`remote-debugging-address` 只是请求参数；必须另用 lsof 验证实际监听是自有的 `127.0.0.1`，才输出 ready。不可用即明确失败，不调整应用签名、安全设置或换用其他方式强行打开调试。

## 冻结的控制接口

```bash
PYTHONDONTWRITEBYTECODE=1 python3 native-renderer-attachment/mac_ci_probe.py \
  "/approved/official-fixture/Claude.app" "$RUNNER_TEMP/new-unique-session"
```

必须同时满足 `sys.platform=darwin`、`GITHUB_ACTIONS=true`、`RUNNER_OS=macOS`、`RUNNER_ENVIRONMENT=github-hosted`。新的 session 父目录必须已存在且在真实解析的 RUNNER_TEMP 内，session 本身必须不存在。缺任何条件拒绝，不在本地启动应用。调用前拒绝已有 Claude/Helper 进程和已知默认 Claude、Claude-Data、官方 container 资料目录；只检查存在性，不读取里面内容。

先验官方 bundle/Team 签名，再在本轮 session 内使用 Mac CI 已有 `/usr/bin/clang` 编译自有 `mac_launch_workspace.m`，仅对这个自有 broker 做 ad-hoc 完整性签名。**官方应用不改签、不改文件**。broker 使用公开 `NSWorkspace openApplicationAtURL` 和 `NSWorkspaceOpenConfiguration`，请求新的应用实例并禁止替换成其他 URL 的既有实例；传入原三项临时 profile/调试参数。HOME 保持正常用户值，仅 TMPDIR/profile 指向本轮私有目录，不再用临时 HOME 破坏正常用户上下文。

回调核对 `NSRunningApplication` 的 executableURL 与 bundleURL 是否对应原验签应用，只返回它的真实 PID、匹配布尔值和 launchDate 毫秒。Python 再核启动时间窗和 ps 启动身份；broker 的 PID/退出码从来不作为应用 PID/退出码。回调成功只是激活证据，随后仍须独有 DevToolsActivePort、默认 profile 未出现、自有127.0.0.1监听全部通过才能 ready。不会导航、读取页面、读取 cookies/tokens、修改 Wi-Fi/TUN/DNS/系统代理或重启。

stdout 是 JSON Lines，仅有以下记录：

```json
{"type":"ready","port":12345,"pid":123,"signatureVerified":true,"profileIsolationVerified":true,"loopbackListenerVerified":true}
{"type":"finished","code":"OWNED_TEST_PROCESSES_STOPPED"}
```

错误为 `{"type":"error","code":"固定代码"}`，退出码 2。终态成功退出码 0。stdin 发送 `stop`、`{"action":"stop"}` 或关闭 stdin（EOF）结束；不要发送任意命令、页面内容或凭据。总生命周期 90 秒；未建立端口或达到生命周期上限均失败。调用方必须等终态，不能仅收到 ready 就将整个探针判为通过。

## 证据范围

控制管道的 stop/EOF 在 ready 前也生效：入口、每个构建步骤之间、请求激活之前、等待端口的每轮均非阻塞检查；尚未 ready 即取消时明确返回 `CI_PROBE_CANCELLED_BEFORE_READY` 并清理已核验测试进程，不等待90秒自然超时。已经开始的单次受限编译/验签/NSWorkspace请求会先在各自超时内收敛；不会把控制输入转发给官方应用。

当前终态包含固定阶段 `phase`、`startupMethod=PUBLIC_NS_WORKSPACE`、`cleanupVerified` 和 `processExit`。公开 NSWorkspace 不提供非子应用的退出码/信号；此时只记 PID 是否已消失（terminationObserved），exitCode/signal 保持 null，明确 `NSWORKSPACE_PID_LIVENESS_NO_EXIT_STATUS`。此前 DIRECT_VERIFIED_EXECUTABLE 历史版本的负返回值 -5 才能证明其子应用 SIGTRAP；不把 broker 成功退出0或内部存活哨兵当成应用正常退出。

当前 NSWorkspace 路线无法取得官方应用 stdout/stderr，`startupDiagnostics` 因此明确 `OFFICIAL_STDIO_NOT_OBSERVED_VIA_NS_WORKSPACE`，不把未知日志记成0字节或猜作 unsupported。此前直接启动路线的16 KiB内存分类器与纯测试保留作诊断历史：只输出明确pattern分类和字节数，不导出原文、不由exit1猜根因。本轮 broker 控制通道最多4096字节，只含固定码/PID/匹配布尔值/启动时刻，不含profile、URL或原始NSError描述。

- 端口必须来自本轮新 profile 中独有、普通文件类型的 `DevToolsActivePort`；解析仅取端口，不输出文件里的调试 URL。lsof 必须显示该端口全部为本轮已记录身份的 IPv4 loopback 监听。
- `profileIsolationVerified` 的范围是**临时 Chromium profile 标记 + 已知默认候选前后未出现**。这不证明应用没有其他自定义存储位置，也不证明 Keychain/所有 renderer/helper/原生硬件读取已被隔离或替换。默认候选本轮出现即失败，不回退到它们，不清理它们。
- 不读取登录态或页面，但原版应用首次启动仍可能自行进行未认证联网。本 helper 不拦截它，也不能宣称生产服务完全零接触。它本身仅使用 ps/lsof/codesign 的有界只读命令；不捕获网络请求或 TLS。
- 调试端口尚未建立不等于无网络、完整模拟或 vendor provider 已接通。此接口最多为调用方提供**自有一次性 CI 实例**的公共调试入口；CDP、renderer 范围和原生读取范围必须单列验证。
- 不运行全局 pkill，不结束其他 Claude/远控/Clash 进程。只记录已验证回调 PID/启动身份以及本轮独有 bundle 的后续测试进程，停止前复核 PID 启动时间，先 TERM 后 KILL，失败输出清理需复核。ps 路径和启动身份只在内存中使用，不写入证据。
- session 文件上限检查为 256 MiB/4096项；文件保留在一次性 CI 私有临时目录，不上传该目录。只归档调用方生成的脱敏结论。CI 结束销毁运行器；helper不删除任何用户目录。

## 纯测试

LaunchServices失败时仅额外保留 `launchServicesError` 的公开错误域枚举与有界数字错误码；不输出 NSError localizedDescription。Mac CI 需要现成 Apple clang/AppKit SDK 来构建这个一次性broker；它不属于客户侧安装依赖，不触发下载/安装Xcode。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s native-renderer-attachment -p test_mac_ci_probe.py -v
```

所有单元测试仅使用固定进程/端口文本和临时普通文件，明确不启动 Claude。Windows 本机可跑这些纯测试；本地命令会在启动前被 CI 门槛拒绝。实际能力是否存在只能由四类原生 Mac CI 的官方应用启动结果确认。
