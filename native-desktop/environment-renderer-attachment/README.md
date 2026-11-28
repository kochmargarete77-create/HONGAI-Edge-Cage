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

先验官方 bundle/Team 签名，然后直接启动原签名主可执行文件的新进程组。请求 `--user-data-dir=<session/profile>`、`--remote-debugging-port=0` 和 `--remote-debugging-address=127.0.0.1`，子进程 HOME/TMPDIR 指向自建 session。本轮未认证启动 stdout/stderr 合计最多保留16 KiB且仅在内存中用于固定模式分类，绝不保存或导出原文。不会导航、读取页面、读取 cookies/tokens、修改 Wi-Fi/TUN/DNS/系统代理或重启。

stdout 是 JSON Lines，仅有以下记录：

```json
{"type":"ready","port":12345,"pid":123,"signatureVerified":true,"profileIsolationVerified":true,"loopbackListenerVerified":true}
{"type":"finished","code":"OWNED_TEST_PROCESSES_STOPPED"}
```

错误为 `{"type":"error","code":"固定代码"}`，退出码 2。终态成功退出码 0。stdin 发送 `stop`、`{"action":"stop"}` 或关闭 stdin（EOF）结束；不要发送任意命令、页面内容或凭据。总生命周期 90 秒；未建立端口或达到生命周期上限均失败。调用方必须等终态，不能仅收到 ready 就将整个探针判为通过。

## 证据范围

终态额外包含固定阶段 `phase`、`startupMethod=DIRECT_VERIFIED_EXECUTABLE`、`cleanupVerified` 和 `processExit`（observed / exitCode / signalNumber / signalName）。只记录清理前观察到的自然退出；例如负返回值 -5 表示 Darwin SIGTRAP，不记成普通 exit 1。由 helper 发出的 TERM/KILL 不冒充原始崩溃；未观察到自然退出时各值保持 null。仍不保存 stderr、崩溃正文、profile 或 URL。

终态 `startupDiagnostics` 仅包含 stdout/stderr 已观察字节数、合计捕获字节数、16 KiB上限、是否截断/到EOF，以及固定分类 `codes`。明确的 unknown/unrecognized option + 指定flag、dyld Library not loaded、HOME/TMPDIR明确失败、GUI/权限错误才产生对应分类；普通 exit 1 或无匹配文本均不猜成“不支持flag”。分类只是输出线索，**不是已确认根因**。不输出原行、匹配文本、变量值、路径、URL或token。观察超过1 MiB则停止本轮并清理，避免无上限日志排空；此时字节数仅为观察到的前缀，不冒充全部输出。投影后清空捕获缓冲，不写任何原始日志文件。

- 端口必须来自本轮新 profile 中独有、普通文件类型的 `DevToolsActivePort`；解析仅取端口，不输出文件里的调试 URL。lsof 必须显示该端口全部为本轮已记录身份的 IPv4 loopback 监听。
- `profileIsolationVerified` 的范围是**临时 Chromium profile 标记 + 已知默认候选前后未出现**。这不证明应用没有其他自定义存储位置，也不证明 Keychain/所有 renderer/helper/原生硬件读取已被隔离或替换。默认候选本轮出现即失败，不回退到它们，不清理它们。
- 不读取登录态或页面，但原版应用首次启动仍可能自行进行未认证联网。本 helper 不拦截它，也不能宣称生产服务完全零接触。它本身仅使用 ps/lsof/codesign 的有界只读命令；不捕获网络请求或 TLS。
- 调试端口尚未建立不等于无网络、完整模拟或 vendor provider 已接通。此接口最多为调用方提供**自有一次性 CI 实例**的公共调试入口；CDP、renderer 范围和原生读取范围必须单列验证。
- 不运行全局 pkill，不结束其他 Claude/远控/Clash 进程。只记录本轮独有 bundle 的进程或自建进程组，停止前复核 PID 的启动时间，先 TERM 后 KILL，失败输出清理需复核。ps 路径和启动身份只在内存中使用，不写入证据。
- session 文件上限检查为 256 MiB/4096项；文件保留在一次性 CI 私有临时目录，不上传该目录。只归档调用方生成的脱敏结论。CI 结束销毁运行器；helper不删除任何用户目录。

## 纯测试

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s native-renderer-attachment -p test_mac_ci_probe.py -v
```

所有单元测试仅使用固定进程/端口文本和临时普通文件，明确不启动 Claude。Windows 本机可跑这些纯测试；本地命令会在启动前被 CI 门槛拒绝。实际能力是否存在只能由四类原生 Mac CI 的官方应用启动结果确认。
