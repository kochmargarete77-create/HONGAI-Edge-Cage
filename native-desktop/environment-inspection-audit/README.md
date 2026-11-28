# Electron Fuse 只读静态审计

本工具只读取已验签官方 macOS `.app` 内的 Electron Framework，分别报告 Mach-O 切片中的 fuse 静态状态。它不翻转 fuse、不改签、不执行 Claude，不访问用户资料、登录态或网络配置。Python 3 标准库，无 npm、Xcode 或第三方 Python 依赖。

## 原生 CI 命令

```sh
PYTHONDONTWRITEBYTECODE=1 python3 native-inspection-audit/audit_macos_fuses.py \
  "/approved/extracted-official/Claude.app" > "$RUNNER_TEMP/electron-fuses.json"
```

只接受一个绝对且真实的 `.app` 目录。签名工具固定为 `/usr/bin/codesign`；复用项目内 `native-capability-audit/audit_macos_app.py`，发布布局对应 `environment-capabilities/audit_macos_app.py`，仅接受这两个明确位置。依赖缺失直接失败，不搜索用户目录、不降级验签。主 bundle 采用既有 Claude bundle ID/Team requirement 深度严格验签；Framework 文件另外要求相同官方 Team 的严格验签，读取后再次验签。

输入使用现有官方包下载/ZIP 预检/空目录解包流程的同一包，独立保存其来源及整包 SHA；本工具无需安装或启动应用。Windows 可执行纯测试，不可执行实际 macOS 审计。CLI 退出码0仅表示全部受识别切片的当前已知静态字段完整观测，2表示缺测/未知/失败；不能用它表示运行时 inspector 已连接。

输出 schema 为 `hongai.electron-fuse-audit.v1`。真实审计 `source=STATIC_SIGNED_OFFICIAL_APP`，测试为 `SYNTHETIC_FIXED_FIXTURE`；包含整体/切片状态、固定 fuse 名称、`ENABLED/DISABLED/REMOVED/UNKNOWN`、布尔或 null、整个 Framework SHA256 及切片 SHA256，不输出路径、原始二进制、命令原始输出或其他身份信息。`REMOVED` 是已观察的特殊状态，不能硬转成 enabled=false。

只检查三条固定 Framework 候选：顶层 alias、`Versions/A`、`Versions/Current`。正常相对 symlink 允许逐组件在 bundle 内解析，最多16次、目标最多2048字节；拒绝逃逸、绝对链接、循环、特殊文件及不同候选实际指向多个文件。Framework 上限2 GiB，固定1 MiB块流式扫描/哈希，识别最多32个有界无重叠 Mach-O 切片；总审计180秒，单次 codesign最多30秒/128KiB输出。文件属性及最终候选变化会拒绝；这不是对抗同用户/root恶意并发篡改的文件锁。

## 格式依据与严格边界

参考 Electron 官方 [fuses 文档](https://www.electronjs.org/docs/latest/tutorial/fuses)、[只读解析](https://github.com/electron/fuses/blob/main/src/index.ts)、[V1 索引](https://github.com/electron/fuses/blob/main/src/config.ts)、[状态常量](https://github.com/electron/fuses/blob/main/src/constants.ts)。V1 sentinel 后是原始数值版本字节0x01与长度字节；索引0–8按官方当前顺序固定，状态0x30、0x31、0x72分别为关闭、开启、移除。配置写入时用的0x90不当成磁盘已确定布尔值。

比官方通用 read 首次匹配更保守：每个切片独立要求恰好一个 sentinel，不能拿一个切片覆盖另一个。重复、缺失、不支持版本/新增长度、未知字节、跨切片越界均明确 `NOT_OBSERVED`。较短的旧 wire 仅记录已有已识别字段，其余保持缺测，整体不宣称完整。名称不代表所有未来 Electron 版本均保持该 schema。

`nodeCliInspect` 只是 Node 主进程 inspector 开关声明，不能由它推出 renderer `remote-debugging-port` 行为、厂商开放元数据 provider、原生 sysctl/IOKit/Metal/helper 可被替换。报告固定 `runtimeInspectorVerified=false`、`nativeHardwareReadsCovered=false`、`vendorMetadataProviderEstablished=false`、`customerReady=false`。不读取或推断 cookie 内容，即使 fuse 名称含 cookieEncryption。系统信任服务可能按 OS 自行访问验签服务，工具不主动发出业务/检测网络请求。

## 纯合成测试

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s native-inspection-audit -p 'test_*.py' -v
```

合成 Mach-O、wire、签名响应与 symlink 解析测试只在本目录 `tmp` 内工作，不执行 codesign、Claude 或网络请求。合成通过不算官方包真实证据。CI 应同时保存原始审计 JSON及原生运行平台，不应把缺测改成“开关关闭”或“能力不存在”。

## 当前 CI broker 的被动权限前检

`permissions_preflight.m` 仅在一次性 GitHub-hosted Mac CI 内编译运行，使用现成 Apple clang/SDK；不下载安装 Xcode，不在本机或客户账户运行。无参数调用，固定 JSON schema `hongai.macos-permission-preflight.v1`。仅调用 `AXIsProcessTrusted`、`CGPreflightPostEventAccess`、`CGPreflightScreenCaptureAccess`，分别输出当前可执行进程的三个权限布尔值。权限为 false 仍属于已观察结果，不是缺测或程序失败。

```sh
/usr/bin/clang -Wall -Wextra -Werror \
  -framework ApplicationServices -framework CoreGraphics \
  native-inspection-audit/permissions_preflight.m -o "$RUNNER_TEMP/permissions-preflight"
"$RUNNER_TEMP/permissions-preflight" > "$RUNNER_TEMP/permissions-preflight.json"
```

不会调用 Request 授权 API、显示授权提示、读写 TCC、创建或发送事件、捕获屏幕、启动 Claude、读取用户资料。固定 `promptRequested=false`、`noEventsSent/noClientLaunch/noProfileRead=true`，拒绝非指定 CI 上下文。这里的 CI 环境检查只是防误运行约束，不是运行器身份的密码学证明。

**结果只属于这个独立的 CI broker**，不能表示客户 GPT、Terminal、其他自动化程序或官方应用具有相同权限；切换可执行文件/签名后需要各自核实。辅助功能和事件权限仅为后续公开 GUI 交互候选的已知门槛，不证明按键、菜单或 DevTools 已可操作。屏幕捕获单列观察，不要求三项全开，更不会因为它为 false 就排除不需要捕屏的事件候选。该程序不尝试下一步交互。
