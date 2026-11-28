# HONG AI 原生 MCPB 接入组件

本目录只负责把**现有原生 stdio MCP bridge**装入官方支持的桌面扩展格式。
Windows 与 macOS 分开构建；客户端不需要 Python、Node 或本组件专用启动器。
MCPB 包内包含原生程序、manifest、范围说明、构建哈希记录及完整第三方许可。

这是真实官方扩展入口，**不是官方硬件/系统读取 provider，也不是完整环境模拟成品**。
没有安装或登录官方 Claude 的自动化验收，不把 stdio 测试当作官方客户端验收。

## 已准备客户的导入

1. 在 Claude Desktop 的 `Settings → Desktop app → Manage Extensions → Advanced settings → Install Extension` 选择本机平台 `.mcpb`。
2. 选择该客户当前账号已经准备好的一个 `.binding` 文件和同一个 `dataRoot`。两项均必填，无默认路径。
3. 查看扩展连接状态与工具列表。客户安装官方扩展所需的确认、macOS Keychain 提示仍由客户授权。

manifest 直接调用已核实的现有 CLI：

```text
<extension>/server/hongai-tools[.exe] bridge --binding <selected-binding> --data-root <selected-data-root>
```

启动不会扫描文件、生成绑定、运行安装流程、修改客户 Claude 配置或主机网络。
每个扩展连接只承载一个选定的已准备 stdio 上游；不自动包住其他扩展、远程 MCP、
Claude 原生遥测或其所有子进程。原工具自己的权限与行为不由该桥接器控制。

## 首次准备仍是独立步骤

当前 `native-tools install --request <明确选择的请求文件>` 会使用请求中的 policy，
并且**改写请求 `configFile` 指向的 MCP 配置**，创建受保护备份与绑定。
这一准备动作必须单独审阅和授权，不能在 MCPB 启动时隐式执行。
本目录不会读取或打包客户的请求文件、policy、凭据、Claude 配置或认证状态。

准备后可在被修改的选定 server `args` 中找到 binding 路径；`dataRoot` 使用原请求值。
MCPB 不会自动删除原先已准备的服务器条目；如不需两个入口，在客户 UI 中停用原条目。
不要删除其 dataRoot。卸载本扩展不等于恢复既有准备流程；该流程依照 native-tools 的
`restore --data-root` 执行冲突安全恢复。

## 构建

构建器仅使用 Go 标准库。必须在目标平台实际执行所选程序的 `version`。
先核对调用方提供的可信 SHA-256，再执行版本检查，检查后再次核对文件未变化。
PE/Mach-O 架构必须与参数一致。拒绝用 Windows 执行记录证明 Mac 构建。
`--out` 必须为绝对 `.mcpb` 路径；已有输出从不覆盖。ZIP 在内存和落盘后均读取验证，
落盘内容的 SHA-256 必须一致，逐项内容、CRC 和清单也必须核对通过才返回成功。

```text
go run . --binary <absolute-native-tools-binary> --sha256 <trusted-sha256> --target win32 --arch amd64 --expected-version 0.1.1-tools-preview --out <absolute-new-file.mcpb>
go run . --binary <absolute-native-tools-binary> --sha256 <trusted-sha256> --target darwin --arch arm64 --expected-version 0.1.1-tools-preview --out <absolute-new-file.mcpb>
```

原生 universal Mac 包使用 `--arch universal`，并要求 Mach-O 同含 amd64/arm64。
版本输出与原生执行平台进入 `PACKAGING.json`；不记录源码位置或客户路径。
构建记录不是发布者签名，也不是官方客户端运行验收。私发扩展需安装新版文件更新。

## 测试与 CI

先从同一 checkout 的 `native-tools` 正常构建实际原生程序，再在本目录测试：

```text
# Run in the native-tools module directory:
go build -buildvcs=false -o <approved-temp>/hongai-tools[.exe] .
# Run the following test from the native-mcpb module directory:
HONGAI_MCPB_NATIVE=<absolute-built-binary>
HONGAI_TEST_ROOT=<approved-existing-test-directory>
go test -count=1 -v ./...
```

临时目录、Go 缓存与测试输出均显式定向项目盘。测试保留自建目录用于复核。
没有 `HONGAI_MCPB_NATIVE` 时原生 E2E 明确 SKIP，不能记录为已通过。

测试验证官方 schema、真实平台/哈希/版本拒绝、ZIP 完整性和可重复构建、禁止覆盖，
并从生成包解析真实命令，在包含中文和空格的真实目录调用原生 bridge 完成
带有必需协议参数的 initialize、tools/list、明确工具名与 arguments 的 tools/call、
精确字段脱敏、业务字段保留、损坏绑定拒绝。仅有合成数据；既有客户配置不读取。
测试中独立创建的合成配置只在显式准备阶段变化；MCPB 启动后字节保持不变。
受保护 binding 文件以只读模式转发，字节不变；错误 root、缺失或损坏绑定均拒绝转发。

规范来源与镜像说明见 `schema/SOURCE.md`。校验器仅实现本镜像使用的 schema 关键字，
遇到未知关键字拒绝；不会把不支持的 schema 当作验证通过。

已知边界与审查记录见 `AUDIT.md`。Go BSD 版权与许可全文来自同一项目 Go 工具链的
`tools/go/LICENSE`，镜像为 `LICENSE.Go-BSD` 并完整进入每个包；schema 随附的上游
许可原文与来源说明同时保留，不将其过渡条款简化成单一许可标签。
