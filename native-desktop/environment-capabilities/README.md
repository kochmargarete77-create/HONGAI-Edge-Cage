# HONG AI · 官方 macOS 应用静态能力审计

这是只读审计工具，不是客户端元数据适配器、模拟器或安装器。只接受一个绝对 `.app` 路径，不启动 Claude，不注入、不改签、不修改系统安全/网络/偏好，不读取用户资料、登录态或账号。

当前仅接受官方 Claude 身份：bundle ID `com.anthropic.claudefordesktop`、签名 Team ID `Q6L2SF6YDW`，执行既有产品使用的 Apple generic anchor + 官方身份 requirement。未来官方改名或换签名需更新审核，不自动降低要求。

## 原生 macOS 运行

Python 3 标准库，无第三方包或客户侧 Xcode 依赖。输入可以是已解压的官方镜像中的应用，无需安装应用、更无需登录。

```bash
export PYTHONDONTWRITEBYTECODE=1
python3 native-capability-audit/audit_macos_app.py "/approved/official-fixture/Claude.app" \
  > "$RUNNER_TEMP/hongai-official-app-capability.json"
```

脚本本身不写任何输出目录或缓存；JSON 输出到 stdout，退出码 0 表示完成静态观察（仍可能 PARTIAL），2 表示未能观察。不要只按退出码把 PARTIAL 当作完整成功，需同时保存并检查 JSON 的 status/scope/issues。原始命令 stdout/stderr 只在内存中有界处理，不写日志、不回显。

固定执行 `/usr/bin/codesign`，先 `--verify --deep --strict` 验官方身份，再对主程序每个已识别 Mach-O 切片读取 CodeDirectory flags 与 entitlement。单命令至多 30 秒，stdout/stderr 合计至多 128 KiB；总命令预算 150 秒。仅终止自己超时的 codesign 子进程，不操作 Claude 或远控进程。系统验签服务可能按 OS 策略访问其信任服务，本工具不拦截这些行为，也不主动请求网络检测或业务网站。

## 报告范围

- 主可执行文件识别 x86_64 / x86_64h / arm64 / arm64e thin 与 fat32/fat64 架构，校验有界切片表、范围与内部标识。不使用执行文件来猜测当前客户硬件。
- 各切片独立记录 Hardened Runtime flags；只输出固定安全 entitlement 白名单，包括 Library Validation、DYLD、get-task-allow、JIT、可执行内存、debugger、App Sandbox/inherit。
- 不导出输入绝对路径、可执行路径、用户名、机器名、设备 ID、任意额外 entitlement、签名原始文本、Cookie 或 Token。
- 空 entitlement 输出、拒绝或解析失败均保持缺测；只有已成功解析的 entitlement 字典中缺少某个键时，才将该键记录为 absent/default false。错误类型、整数或字符串不冒充布尔值。
- `--deep` 验签涉及嵌套代码完整性，**不等于**已枚举各 helper 的 entitlement；报告明确 `helperEntitlementsCovered=false`。本次也不验证 notarization、运行时行为、MCP 或业务会话。
- 无论安全声明是开还是关，`vendorMetadataProviderEstablished=false`、`officialProcessAdapterConnected=false`、`customerReady=false`。安全声明只能说明签名中有哪些能力，不能证明客户端支持外部元数据 provider，也不授权注入或改变其读取行为。
- 输入是调用者批准的公开应用包。检查文件身份/尺寸/时间变化；不是抵御同用户或 root 恶意并发更改的强制锁定机制。

## 现有 Mac CI 接入

参考 `release/environment-tools-installers.yml` 的官方镜像下载流程。复用同一已下载并解压、经过预期官方验签的 `HONGAI_VALID_INSTALLER`，无需再下载一份。四种原生运行器分别执行（macOS 15/26 × Apple Silicon/Intel），保持 CI 的独立目录与 source commit：

```bash
export PYTHONDONTWRITEBYTECODE=1
python3 -m unittest discover -s native-capability-audit -p 'test_*.py' -v
python3 native-capability-audit/audit_macos_app.py "$HONGAI_VALID_INSTALLER" \
  > "$RUNNER_TEMP/hongai-official-app-capability.json"
python3 - "$RUNNER_TEMP/hongai-official-app-capability.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
assert d['schema'] == 'hongai.native-capability-audit.v1'
assert d['source'] == 'STATIC_OFFICIAL_APP_INSPECTION'
assert d['signature']['requirementVerified'] is True
assert d['officialClientLaunched'] is False
assert d['vendorMetadataProviderEstablished'] is False
assert d['officialProcessAdapterConnected'] is False
# PARTIAL should fail the complete static-audit CI gate without deleting evidence.
assert d['status'] == 'OBSERVED', d.get('issues')
PY
```

保留 JSON 与 CI 源码版本；报告本身不含来源下载 URL 或全程序 SHA，需与现有镜像来源与哈希/签名证据一起归档。此目录当前单元测试使用固定合成 plist/Mach-O/命令响应，明确输出 `SYNTHETIC_FIXED_FIXTURE`；其通过不能替代上述原生 audit 执行，也不证明目标客户端已接入模型。

Windows 只运行纯单元测试；不尝试执行 codesign 或官方应用。合成测试临时文件仅在本目录 `tmp` 下创建与清理，不写系统用户目录。

## 解包前 ZIP 安全预检

`validate_mac_archive.py <一个绝对ZIP路径>` 仅读档案并输出预检 JSON，**不解包、不执行、不修改档案**。先限制中央目录大小/条数、总展开大小和 link 大小，再逐组件解析 symlink 链与 `..`，拒绝逃逸、循环、Mac 大小写/Unicode重名、目标别名覆盖、特殊文件，以及 local-header 与 central-directory 名称不一致。link 至多 4096 字节，不把任意 link 内容一次读入内存。兼容普通 Framework 的 `Versions/Current` 链和有界 ZIP64。

预检通过后 CI 使用 `mktemp -d` 创建**新的空目录**，然后才运行 `ditto`。最终仍必须验签官方 `.app` 并读取真实声明，ZIP 预检不证明发行方身份或应用已运行。预检/审计输出始终保留；PARTIAL 不满足完整静态能力审计门槛。

## 官方技术边界

- [Apple Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime)
- [Apple Library Validation](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation)
- [Apple DYLD entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-dyld-environment-variables)
- [Claude 官方 Desktop 扩展入口](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop)

厂商签名中的例外不等于存在受支持 provider 接口。已公开的 MCP 扩展提供工具/资源/提示；其接通与主进程、renderer、helper 的原生元数据读取覆盖必须分别验收。
