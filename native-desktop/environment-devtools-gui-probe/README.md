# 官方内置 DevTools · Mac GUI Stage1 探针

**研发 CI 探针，不是客户安装器。** 本阶段只证明正常无参数启动的官方应用里，是否能用公开 GUI 取得真实内容 renderer 的两次白名单元数据读回。不会修改时区；`overrideRequested/readbackChanged/restored=false`，不把只读结果冒充完整环境接入。

## 命令与依赖

只允许一次性 GitHub-hosted `macos-15` Apple Silicon 用户，必须同时满足原生 darwin 与 GHA/macOS/ARM64/hosted 环境标识；这些标识是防误用约束，不是密码学证明。禁止本机和客户账户执行。Python3 标准库、CI 现成 Apple clang/AppKit/ApplicationServices/CoreGraphics，无 pip/npm、无额外 Xcode 安装。

```sh
PYTHONDONTWRITEBYTECODE=1 python3 native-devtools-gui-probe/run_gui_probe.py \
  --app "$HONGAI_OFFICIAL_CI_APP" \
  --archive "$HONGAI_OFFICIAL_CI_ARCHIVE" \
  --session "$RUNNER_TEMP/new-unique-gui-session" > gui-stage1.json
```

沿用 root 现有官方来源拉取、ZIP 安全预检、空目录提取流程。本轮固定 R8 官方 universal `7.37095.0`、ZIP SHA256 `800806556cacece6bdacbb9f3aef1849a9ed8d6fc2ee0eb2ed881a098d094eab`；不自动接受新版本。核对已提取主执行文件与该档案同一条目的实际 SHA，随后以既有官方 bundle/Team requirement 深度严格验签。复用项目 `native-capability-audit/audit_macos_app.py` 或发布 `environment-capabilities/audit_macos_app.py` 两个明确布局。签名不是 notarization，也不是账号或运行时验收。

## 执行边界

1. 已知默认 Claude、Claude-Data、官方容器资料目录必须全部不存在；只查存在性，不读内容。仅创建本轮新 `~/Library/Application Support/Claude/developer_settings.json`，内容 `{"allowDevTools":true}`，目录/文件独占创建，不覆盖任何旧资料，不删除 profile。参考 [MCP 官方调试指南](https://github.com/modelcontextprotocol/docs/blob/main/docs/tools/debugging.mdx)。这是一次性 CI 的明确例外，不能搬到客户已有资料上。
2. 在私有新 session 编译并仅 ad-hoc 签名**自己的 GUI broker**。该同一程序先调用 `AXIsProcessTrusted`/`CGPreflightPostEventAccess`，缺权限即失败；屏幕捕获只单列值，不作必需条件。不请求授权、不改 TCC，不借用另一个测试进程的权限结论。
3. 正常 NSWorkspace 激活官方 app，`arguments=[]`，不传 debugport、不改 HOME、不关系统安全、不改官方签名。核对真实 NSRunningApplication PID/启动时间和路径，按同启动身份记录 bundle 子进程。未知 PID 交接不继承归属、不杀未知新实例。
4. 使用[当前 MCP 文档](https://modelcontextprotocol.io/docs/2026-07-28/tools/debugging#using-chrome-devtools)的 Command-Option-I；仅未观察到 DevTools 窗口时，再试 GitHub 旧文档的 Command-Option-Shift-I，最多两个明确来源的候选，并记录枚举。发出按键不代表打开成功，必须实际识别自身 AX 窗口、Console prompt、该 prompt 的 `console-messages` 祖先，且各 AX 对象的 PID 必须仍属于已核对本轮进程。DOM ID 未映射到 AXDOMIdentifier 或结构不明确时返回缺测，**不降级全树搜任意 marker**。AX 每阶段最多10秒，消息0.2秒，分页64，最多512节点；最新有证据的层级修正为深32，节点/时间上限未扩大。控制台输出先取字符数，最多2048字符，再以有界 `AXStringForRange` 读取；程序化扫描不导出 AX 树、页面正文、网络正文、窗口 URL 或任意 console 文本。
5. 固定只读表达式使用两个独立 nonce。完整 marker 在输入中分段拼接，完整预期 JSON 不在表达式里；提交 Return 前核对结果不存在，提交后仅在已识别输出区域解析当前 marker 的完整 JSON。排除输入 prompt 子树；命令 echo 无完整 marker；预先出现的 eager/旧结果拒绝。
6. 现场读取仅为 origin 枚举、top-level 布尔、已知未登录路由布尔和 `Intl.DateTimeFormat().resolvedOptions().timeZone`。只有唯一 DevTools 内容窗口匹配 `https://claude.ai`、顶层、明确未登录路由后，再用第二 nonce 在同一窗口确认，才记只读 metadata 观察。iframe、titlebar、未知 origin、未知登录状态或多个内容候选都不认成功。**AX 窗口不是 CDP targetId**，本阶段不声称取得原生进程或所有 JS world 的身份。
7. 不读写剪贴板、不用 AppleScript、默认不截图，不读取 Cookie/Token/配置内容，不调用网络业务接口。只有后文显式 CI 可选参数允许单窗条带诊断，其像素可能包含 fresh 未登录页面或 DOM 文字。按目标 PID 发送有限键盘事件；每段输入前核对 DevTools 窗口/Console prompt 焦点，变化即停。默认资料由官方 app 正常生成，不归档、不删除。
8. broker 工作期限140秒，随后精确 TERM/KILL 清理已核对 PID/启动时间/路径的本轮进程；wrapper165秒后发 stop，再给10秒收敛。超限无法确认清理就失败，不输出绿色。无全局 pkill，不碰远控/Clash。未完成的启动请求也不能记清理已验证。原始 stderr 丢弃，固定阶段和失败码保留。

## 首轮真实 GUI 反馈后的最小诊断修复

首轮真实运行仅确认编译、权限和清理通过，未识别到 DevTools。已发送按键不足以判定窗口实际打开；这也不能证明开发设置被拒绝。

- 正常启动后先等待官方进程 `active`、`finishedLaunching`、唯一 owned `AXStandardWindow` 及同一个实际 focused/main 窗口，核对激活结果；没有这些证据不发送快捷键。之后每段输入仍核对当前 active/focus。
- 输出 `uiDiagnostics` 的固定布尔、计数、分类和 AX 错误枚举。区分 AX 为 EMPTY、UNSUPPORTED、CANNOT_COMPLETE 与实际窗口计数；未知计数为 null。可选 WindowServer 只取已归属 PID 的正常/可见窗口数量，不读取窗口名、截图或窗口正文。没有 capture 权限时跳过该可选诊断，不要求客户打开三项权限。
- 仅识别菜单栏的 Developer/View 分类与三个固定内置 DevTools 菜单项标签。两条文档化快捷键均未出现窗口时，只有唯一 enabled 且 owned 的公开 DevTools 菜单项才尝试 AXPress，动作成功仍须观察真正的新窗口。没有匹配就失败，不点击任意开发/登录菜单。
- DevTools 标题仅作诊断分类，完全不参与候选通过条件。开发设置仍只写官方 MCP 文档指定的新 Claude 目录，不猜测或批量写其他位置。

## 新窗口出现、标题不匹配后的结构归属增量

第二轮真实 CI 已确认快捷键后新增一个 owned 窗口，但两个窗口的标题都不是预期 DevTools 标题。这证明了新窗口出现，不能单凭此判定其用途。本增量只消除标题依赖，不放宽输入和结果归属门槛。

- 仅允许**唯一新 owned 窗口**作为候选，每次结构检查及两次 metadata 读取前重新核对；增加其他窗口或身份改变即停。标题既不必要，也不充分。
- 输入前只读取角色、固定控件标签和归属，不读取静态文本正文、页面或通用 AXValue。可接受的结构为：唯一 `Console prompt` 编辑控件及其 `console-messages` 祖先；或唯一 `Panels` tab group 内的唯一 `Console` tab、至少两种同组的固定同伴 tab，加唯一 `Customize and control DevTools` 控件。tab 必须以最近的 tab-group 祖先归属，不能跨面板凑数。
- 这些固定标签来自 Chrome DevTools 的 [InspectorView](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/ui/legacy/InspectorView.ts)、[MainImpl](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/entrypoints/main/MainImpl.ts) 和 [ConsolePrompt](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/panels/console/ConsolePrompt.ts)；其 AX 映射仍须真实 CI 验证，不能把源码 DOM/ARIA 规则当成 macOS AX 映射已验收。
- 只有完整结构成立才点击已识别 Console tab，并回读该具体控件的标量选中态；取消了向未经结构确认窗口输入 `Show Console` 命令的路径。只读表达式输入前仍须唯一 prompt、明确输出祖先、实际窗口/prompt 焦点、每对象 owned PID 复核。
- `uiDiagnostics` 仅新增固定控件计数、结构模式和动作状态；不输出实际标题、标签、AX 树或原始控制台。两个 nonce、白名单 origin、顶层、明确未登录路由、同一窗口确认和精确清理门槛保持不变。
- 若本版 Chromium 没把 `console-messages` 映射到可辨识 AX 祖先，则明确 `DEVTOOLS_CONSOLE_OUTPUT_STRUCTURE_NOT_OBSERVED`；不改用任意文本搜索、剪贴板或宽泛祖先猜测。此时该公开 GUI 路径仍未验收，不继续增加快捷键或声称原生接入完成。

## 渲染器辅助功能树的公开启用机制

第三轮真实 CI 的新 owned 窗口内，固定 Chromium 控件计数均为零；此前 broker 没有设置 `AXManualAccessibility`。这只能提示可能缺少完整 renderer AX 树，不能据此认定该窗口就是 DevTools。

本增量按 [Electron 官方辅助功能文档](https://www.electronjs.org/docs/latest/tutorial/accessibility#macos) 对已核验本轮 app PID 的 AX 应用对象查询原布尔和可设置性，原值必须确为 CFBoolean 且该属性可设置。原值未知/不可设置即固定失败，不猜成 false。原值已为 true 时不修改；否则仅请求该应用属性为 true 一次，等待有界 2.2 秒后记录固定读回分类，再继续原结构及双标记验收。不会切换 VoiceOver、`AXEnhancedUserInterface`、全局辅助功能或 TCC，也不增加启动参数、不改官方签名。

[Chromium 文档](https://www.chromium.org/developers/design-documents/accessibility/#how-chrome-detects-the-presence-of-assistive-technology) 说明完整 AX 暴露按需启用；[Electron 实现](https://github.com/electron/electron/blob/main/shell/browser/mac/electron_application.mm) 还包含延迟启用及精确 AX mode 比较。因此 setter 返回成功或 getter 为 true/false 都不能代替 DevTools 结构、目标 renderer 或 nonce 读回证据。`uiDiagnostics` 分别记录可设置性、原值、请求、读回和恢复的固定状态，不输出任意 AX 内容。

finally 在原 PID/启动身份仍相同时，恢复本轮修改前的已读布尔并复核读回；取消或阶段超时也执行这条有界恢复路径。恢复读回不一致就不能宣称成功；进程已结束只记录无存活进程态，不伪造已恢复。该布尔读回匹配不等于证明完整内部 AX mode 的所有位已还原，最终仍须精确清理本轮进程。本轮继续只读 Stage1，不改时区，也不扩大原生硬件/MCP/账号业务覆盖。启用后若结构仍不可识别，此候选仍未验收，不继续猜其他属性或快捷键。

## 进程发现性能修复与归属边界

第四轮真实 CI 已确认公开 AX 属性请求与原布尔恢复成功，但探针自身 `PROCESS_SNAPSHOT_TIME_LIMIT` 阻断了后续观察。原实现每次存活检查都解析全机所有可读执行路径及符号链接，容易把无关进程的文件系统耗时引入本轮实验；这类工具超时不能解释成官方平台不支持。

- 高频扫描先只读取 BSD PID 的启动身份和父关系；精确路径及 canonical 处理仅用于 root、已 owned 身份及从相同启动身份扩出的候选子树。父 PID 相同但父身份已复用时不扩展；子进程启动早于父进程也不认关系。候选不是自动 owned，仍需原精确路径、bundle 范围及已验证父身份共同成立。
- root 每次存活检查、每个 AX 对象所有者检查仍核对 PID、启动时刻和精确路径。精读前后再次核对 BSD 身份与 kernel 原始路径；存活但路径/身份无法确认时明确失败，不能当已退出。
- 初检、handoff 检查、退出清理仍做全局 kernel 路径预筛，再只精读匹配本轮 bundle 或已 owned 的候选。其他程序路径不做 canonical；窗口计数诊断也先排除非 owned PID。全局最多32768个初始 PID、4096个候选和原3秒扫描期限保持不变，未知 handoff 不继承归属、不杀未知实例。退出仍精确清理 owned 并拒绝把未知存活 bundle 实例记成已清理。
- `uiDiagnostics` 仅新增 `processSnapshotMode` 和两个计数；计数超出本协议上限时为 null，不导出 PID、父关系、执行路径或其他程序名。
- 同一 `.m` 文件提供 `--snapshot-policy-fixtures`：只处理合成字典，不读取真实进程、不启动 app，不用 AX/TCC。CI 先编译该文件运行12项 native 合成检查，再进行官方 app 实验。检查涵盖10000个无关进程不进入精读候选、子树、PID复用、旧时间戳、孤儿/重挂父关系、循环、bundle前缀边界、外部子进程不adopt、精确身份变化拒绝和候选上限。其独立 receipt 永远标 `SYNTHETIC_FIXED_FIXTURE`，不冒充真实进程验证。

## 显式可选的单窗顶部条带诊断

仅在一次性、全新且未登录的同一 GitHub macOS15 ARM CI 用户中，以下可选参数允许调查“唯一新窗口已出现，但无法归属 DevTools”的实际窗口形态。默认不截图，不可用于本机或客户已有资料。

```sh
python3 run_gui_probe.py --app "$HONGAI_OFFICIAL_CI_APP" \
  --archive "$HONGAI_OFFICIAL_CI_ARCHIVE" --session "$RUNNER_TEMP/new-unique-session" \
  --diagnostic-window-thumbnail > official-gui-stage1.json
```

新增源文件为 `window_thumbnail.m` 和 `test_thumbnail_protocol.py`，没有新头文件。编译原 `gui_probe.m` 时同时链接该 `.m`、`ScreenCaptureKit` 和 `ImageIO`；原有 `.m/.py` 导出白名单即可覆盖。`gui-ci.yml` 已补实际链接和独立合成像素测试步骤。

1. 截图只发生在原强结构检查失败后、仍存在唯一新 owned AX 窗口时。该同一 broker 再查 `CGPreflightScreenCaptureAccess`，缺权限只记录固定失败，不调用 Request API、不请求授权、不修改 TCC。原官方包验签、原始档案 SHA、fresh profile 存在性检查、正常启动和精确进程归属前置保持。
2. 仅取目标 AX 窗口 PID、位置和尺寸，按 point 坐标与唯一 onscreen/layer0 CGWindow PID/边界匹配，再核同一 `SCWindow` 的窗口 ID、PID、frame。获取图像前和 PNG 写入前再次核对 PID/启动时刻/精确执行路径、唯一 AX 新窗口、CGWindowID 与同一几何；有歧义、窗口消失或位置变化即不落盘。不读取窗口原始标题，也不读取其他应用名。
3. 使用 Apple 公开的 [desktopIndependentWindow 过滤器](https://developer.apple.com/documentation/screencapturekit/sccontentfilter/init(desktopindependentwindow:)) 与 [SCScreenshotManager](https://developer.apple.com/documentation/screencapturekit/scscreenshotmanager) 只取指定单窗；不调用显示器/全屏/屏幕矩形捕获。禁 cursor、音频和子窗口包含，忽略阴影。窗口映射、共享内容与图像回调合计最多8秒，并响应取消/应用身份改变。
4. [Apple 明确指出 `sourceRect` 对单窗捕获无效](https://developer.apple.com/documentation/screencapturekit/scstreamconfiguration/sourcerect)。因此完整**单窗临时帧**只请求/接受≤1024×768像素并仅留内存；随后先裁出其顶部三分之一且最多256行，才进行 PNG 编码。不保存完整帧，短窗口也不全幅保存。PNG最多1024×256、512KiB，且不携带来源路径或原始图像元数据。此范围仅获授权的无账号 CI 研发形态诊断，不读取 profile、Cookie、剪贴板或网络正文；不得将其扩展到真实已登录客户窗口。
5. 只在本轮新私有 `session/thumbnail/` 中以 O_EXCL/O_NOFOLLOW、0600 创建固定 `owned-window-thumbnail.png`。独立 `thumbnail-diagnostic.json` 保留原 Stage1 状态/失败码、固定诊断元数据和裁剪 PNG SHA256。导出再验证普通私有文件、字节上限、PNG signature/IHDR实际尺寸与 SHA，随后只复制两个固定文件；不递归归档 session/profile。
6. `gui-ci.yml` 单列输出 `dist/window-thumbnail-diagnostic.json` 与 `dist/owned-window-thumbnail.png`（仅在真实生成并复核后）。原 `official-gui-stage1.json` 中的 `windowThumbnailDiagnostic` 仅为研究诊断。捕获成功、像素或标题条**均不能**把 `devToolsOpened`、`targetIdentified`、`metadataReadbackAccepted` 或原生/完整环境覆盖改成通过；原失败码继续为 `OWNED_NEW_WINDOW_WITHOUT_DEVTOOLS_STRUCTURE`。诊断导出自身失败也不覆盖原 Stage1 结论。

`--thumbnail-policy-fixtures` 在原生 CI 编译的同一自有 broker 中运行8项合成测试，不读取真实窗口或进程、不截图。它验证 point/像素分离、异常/重复几何拒绝、画幅限制和 PNG 编码；红色顶部/蓝色底部固定像素图经同一裁剪与 PNG 解码后必须只剩红色，证明保存的是顶部。其 receipt 固定 `SYNTHETIC_FIXED_FIXTURE/realWindowCaptured=false`，不能作为官方窗口诊断证据。

## 真实条带确认 DevTools 后的公开 Console 选择

GUI6 的单窗条带已实际显示 `Developer Tools`，当前为 Elements 面板，Console 标签可见。它纠正了旧实现只识别 `DevTools` 标题、且先要求英文 `Panels` AX 组合的过窄假设；并不证明任何 JavaScript 元数据已读回。**该条带包含未登录页面的 Elements DOM 片段**：历史 `pageBodyOrNetworkRead=false` 只能解释为未做程序化 body/network payload 抽取，不能解释为像素中完全没有页面文字。历史产物保留不改；新报告明确 `pageBodyOrNetworkReadScope=NO_PROGRAMMATIC_BODY_OR_NETWORK_PAYLOAD_EXTRACTION`，条带诊断明确 `contentScope=MAY_INCLUDE_FRESH_UNAUTHENTICATED_PAGE_OR_DOM_TEXT`。

- GUI6 后的第一轮增量曾对唯一新 owned 窗口核对标题/身份/焦点后，发送一次 [Chrome 文档 Console 快捷键 Command-Option-J](https://developer.chrome.com/docs/devtools/console/reference#open_the_console_panel)。GUI7 截图确认仍停在 Elements，故本宿主上的该动作未被证实采用；不能继续把文档对 Chrome 的快捷键保证扩大成 Electron 独立 DevTools 窗口的保证。最新单轮修复见下节，不再追加该快捷键。
- 之后重新定位实际 Console prompt 和同窗口输出祖先，优先用二者结构判定；英文 `Panels`、Customize 工具栏映射不再是这条路径的先决条件。发送快捷键本身不设置 `devToolsOpened` 或 metadata 接受标记。
- [Chromium 原生 Mac 实现](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/ui/accessibility/platform/ax_platform_node_cocoa.mm) 中 `AXDOMIdentifier` getter 读取 `kHtmlId`。本轮只以真实 `AXDOMIdentifier=console-messages` 证明该输出祖先的 DOM 身份；`AXIdentifier` 是另一个属性，只独立计数，取消把它当 DOM id 的 fallback。DOM 属性不暴露或没有同 prompt 的明确祖先就仍缺测，不在任意 group/window 文本中找 nonce。
- 新增仅固定角色、已知标签/属性的可读计数与遍历深度边界标记；不导出 AX 全文、原始标签、页面源码或网络载荷。零计数只描述本次有界扫描，没有观测到不等于全平台不存在。
- 强验收保持：唯一实际输入窗口与 prompt、每次事件前的 PID/启动时刻/路径和焦点复核、提交前不存在的分段 nonce、提交后明确输出区的完整 JSON、白名单 origin/顶层/未登录路由、第二 nonce 同窗口确认及精确清理。若仍失败，条带只作诊断，不改变 Stage1 结论。
- 当前仍只允许一个新候选窗口。若后续实际出现两个 DevTools，必须另外设计逐窗的独立只读 origin 取证并唯一归属内容 renderer；这一轮未实现该扩展，绝不任选一个或按标题 URL 断定主内容。

原生 CI 同一源提供 `--console-policy-fixtures`，当前18项合成标题/DOM 属性、深度/剪枝及 prompt 选择政策反例，固定 `realConsoleOpened=false`。本轮所有原生硬件、helper/MCP、账号业务、首次启动及完整环境覆盖仍 false；不把 Console 局部读回候选提升为全原生接入。

## GUI7 深度截断证据后的单轮修复

GUI7 实测只有22个已遍历节点，却触及深12边界，已有 WebArea 和13个可读 AXDOMIdentifier；同时条带仍为 Elements。由此只能定位探针深度上限截断和快捷键未采用，不能宣称平台没有 AX 控件或 DevTools 不支持 Console。

- 深度12调整为32；同一次遍历的512节点、64分页、0.2秒消息和10秒阶段上限保持。新固定计数明确当前深度/节点配置。达到界限仍拒绝缺测，不放宽到任意文本或页面全文。
- Console 选择使用单独的结构遍历，只读角色/子角色/固定标签，剪去 AXOutline、AXStaticText 和 TabPanel 正文分支；TabGroup、tab/radio、普通 Group 容器不因该剪枝而被丢弃。正文剪枝**不用于**后续真实 Console 输出区读回。
- 从实际 tab 控件的最近 TabGroup 归属，要求同组唯一 Console 且有 Elements 与 Sources 或 Network 固定同伴；匹配组也必须唯一。无需名为 `Panels`，不点击坐标或任意网页文本。确认该真实 tab enabled、窗口焦点及本轮进程身份后，只发一次 AXPress；记录动作结果和可读选中态，不再发送 Command-Option-J 或追加快捷键。
- 动作后重新获取实际 prompt/AXDOM 输出祖先，只接受这一直接结构进入元数据阶段。取消旧 Panels 备用路径中的第二次 AXPress，避免重复动作。没有唯一控件、动作未确认或输出未读回，都不能设置 metadata 接受。
- 双 nonce、明确输出上下文、origin/顶层/未登录路由、同窗确认及精确清理保持；全部环境/硬件/身份覆写保持未实现、未执行。本轮只进行这一次有证据的兼容修复，仍不成立就记录具体边界，不继续猜键或降低证据。

原生12项 Console 政策 fixture 中新增对共享生产函数的深度31/32边界、12层仍可继续、正文剪枝、TabGroup/radio/tab/普通Group不误剪，以及唯一Console/同伴组合的反例。它们不是实际控件或官方客户端读回证明；真实操作仍须这轮 CI 单独验收。

## GUI8 实际 Console 选中后的 DOM prompt 适配

GUI8 已实际显示 Console 选中，动作选中态为 true，观察到唯一 `console-prompt` DOM 标识、唯一 `console-messages` 标识及一个文本输入角色。旧实现却只用 TextArea/Field 的英文 Title/Description 判断 prompt，导致零匹配；动作成功仍没有元数据读回。

- [ConsoleView 源码](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/panels/console/ConsoleView.ts) 将 `console-prompt` 包裹元素置于 `console-messages` 中；[ConsolePrompt 源码](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/panels/console/ConsolePrompt.ts) 在其内部构建 CodeMirror 编辑器及 eager preview。新实现据此只接受精确 `AXDOMIdentifier=console-prompt`，不把英文 label 或 AXIdentifier 当锚点。
- 同一 owned 窗口内先找锚点，遇到锚点不在外层继续展开；再从该锚点相对深度零、有界扫描其子树。两段合计共享512个节点，均最多32层、原阶段/消息时限。子树读取失败、层级/节点截断、外层或嵌套锚点重复都只诊断，不能输入。
- 锚点下必须只有一个 AXTextArea/AXTextField 角色，且 enabled=true，再逆向核对编辑器→锚点→同一窗口祖先与本轮进程归属。只称**可聚焦文本输入候选**；AXValue 可设置性单列只读诊断，不把它与键盘可编辑能力等同。输入前仍需原有 Focus 写入及实际焦点精确读回，最后以真实 nonce 执行结果作采用证据。找不到唯一候选则不输内容。
- 输出区域仍须从该输入候选的祖先中，以明确 `AXDOMIdentifier=console-messages` 证明，祖先链最多32层。实际结果读取排除整个已确认 DOM prompt 包裹，连同内部编辑器和 eager preview 一并排除；不再只排除编辑器节点，不扫描全页或任意窗口 marker。
- 新增固定锚点/输入角色/完整性/祖先状态和计数，不输出编辑器内容或标签原文。两次 nonce、提交前结果不存在、实际输出上下文、origin/顶层/未登录路由及同窗确认保持；未读回仍全部 false，没有环境覆写。

共享生产判据新增6个 native 合成反例：精确 DOM 锚点与 native id 不混同、输入角色限制、锚点0/2拒绝、输入0/2及未启用拒绝、不完整范围/祖先不符拒绝。Console 政策检查现为18项，加原12进程/8裁剪检查，共38项 native 合成检查；它们不代表实际官方 Console 元数据已经读回。

输出 schema `hongai.official-devtools-gui-probe.v1`。`settingsWritten`、`devToolsOpened`、`targetIdentified`、`metadataReadbackAccepted`、`cleanupVerified` 分开。成功状态仅 `READ_ONLY_RENDERER_METADATA_OBSERVED`；原生硬件/helper/MCP/账号业务/首次启动覆盖/完整环境始终 false。本探针仅用于官方客户端兼容和只读诊断，不进行或规划 Sensors/Protocol Monitor 时区、locale、hardware 或地区覆写，不开展伪造设备身份或让签名客户端采用虚假环境信号的实验。`restored=false` 不表示已完成任何环境覆写的复原。

## 纯测试

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s native-devtools-gui-probe -p 'test_*.py' -v
```

测试只构造固定合成协议与本目录 `tmp` 中的普通文件，不编译/运行 macOS broker，不启动官方应用。纯测试通过不代表 GUI 已实际工作；首次原生 CI 的编译、窗口结构和实际读回都必须保留独立证据。
