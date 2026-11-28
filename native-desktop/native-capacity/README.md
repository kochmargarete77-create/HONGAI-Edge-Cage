# HONG AI capacity core

这是独立、仅 Go 标准库的产品容量账本。尚未接入当前工作台全部安装、日志、恢复或更新写入口，未发布到客户发送区。

## 预算与真实覆盖范围

- 默认愿意分配的预算范围是 **10–15 GB（十进制）**，设计上限 **20 GB**。没有最低占用要求，功能满足时越小越好，不生成填充文件。`MaximumBytes` 可以设置更严格的本地上限，不能高于 20 GB。
- 只计算明确登记为本产品所有的文件/目录，以及账本自身元数据。官方 Claude 程序与数据、客户业务工程必须明确排除；不会遍历排除目录。
- 程序可登记为单个文件（带预期 SHA-256），不会为统计这个文件扫描其 Downloads/Desktop 等共享父目录。目录登记必须是本产品专用目录。程序与依赖可能由构建静态合并，不能虚构六个空目录来充当完整部署。
- program/dependency/data/cache/update/recovery 六个角色必须分别声明：真实资源 `RESOURCE`；有构建证据的静态包含 `EMBEDDED`；有构建证据且本构建不使用的 `NOT_USED_BY_BUILD`。现有运行时、日志、MCP 备份可用带证据的 `COLOCATED`，把多个逻辑角色显式指向同一个已登记、专用的 data DIRECTORY；物理资源只计一次，不搬客户资料，也不靠创建空目录推断用途。缺角色、缺路径、链接/重解析点、硬链接、未知文件类型、资源重叠、程序摘要变化、计量期间变化或未知卷信息均为 `UNKNOWN`，拒绝新预留。
- `COLOCATED` 仅证明共享目录的容量登记与用途授权，不是程序哈希或运行完整性认证；已有 FILE 的预期 SHA-256 校验不放宽。共享目录中实际 runtime 完整性需由产品现有运行收据另行验证，报告 `integrityBasis` 明确该边界。共享恢复资料已包含在物理总量中，但未按角色拆分；`retainedOldVersionBreakdownKnown=false`，不能把单列旧版/恢复数字当作全部备份占用。
- 排除可用 `OUTSIDE_CATALOG`（明确本地路径，只查重叠而不遍历内容）、旧版 `NOT_INSTALLED`（显式声明，没有安装发现能力），或 `POLICY_OUTSIDE_CATALOG`（必须空路径，政策性排除全部非自有、官方 Claude 与客户业务资源，不声称它们尚未安装或路径已经枚举）。政策模式不扩大遍历，报告显示模式、`exclusionPathsEnumerated=false` 和 `excludedResourceAbsenceVerified=false`；`FullDeploymentMeasured` 仍为 false。
- 只读计量返回文件实际 logical bytes 与 allocated bytes；每个文件按两者较大值计费。包括已保留旧版、现有恢复备份、更新暂存与持久预留。文件系统目录元数据不包含在文件字节总量中，磁盘可用空间和安全余量另行检查。
- 当前 catalog 没有产品全部安装器/OS 缓存的真实接入凭据，`FullDeploymentMeasured` **始终 false**。一个 catalog 在预算内，不等于整套产品已经完整计量，也不等于操作系统硬配额。`InstalledWritersIntegrated`、`OSHardQuotaEnforced`、`ExternalWritesIntercepted`、`PowerLossDurabilityAccepted` **始终 false**。

## 接口

```go
Create(existingEmptyPrivateControlRoot, manifest, options) (*Ledger, error)
Open(privateControlRoot, options) (*Ledger, error)
ledger.Measure(ctx) Report
ledger.Reserve(ctx, Plan{ResourceID, RelativePath, Bytes, SHA256, Purpose}) (Reservation, Report, error)
ledger.CopyNew(ctx, reservation.ID, reader) (WriteResult, error)
ledger.CancelUnused(ctx, reservation.ID) error
ledger.ReconcileCommitted(ctx, reservation.ID) error
ledger.ManifestDigest() string
ledger.RebindProgramSource(ctx, ProgramSourceRebind{...}) (ProgramSourceRebindResult, error)
ledger.DiscardUncommittedProgramSource(ctx, bindingID, expectedCurrentManifestSHA256) error
CreateWithBootstrap(ctx, controlRoot, manifest, options, bootstrapSpec) (*Ledger, BootstrapState, error)
ResumeWithBootstrap(ctx, controlRoot, dataRoot, options, bootstrapSpec) (*Ledger, BootstrapState, error)
InspectBootstrap(controlRoot, dataRoot, bootstrapSpec) (BootstrapState, error)
ledger.FindBootstrapMetadataReservation(ctx, bootstrapSpec, exactPlan) (BootstrapMetadataReservation, error)
ledger.ResumeBootstrapMetadata(ctx, bootstrapSpec, originalTicketID, fullExpectedBytes) (WriteResult, error)
ValidateDedicatedDirectory(proposedAbsolutePath) error
```

`Create` 只初始化选定的、已存在且空的 private control 目录；不创建角色资源目录、不修改已存在程序或资料。初始化自身元数据也先检查角色完整、两次真实资源快照、manifest 新占用预算与控制目录可用空间；未知、空间不足或超限时不会先写账本再报错。控制目录需要部署者提供适当的本地访问权限；它不是对同一用户或管理员的保密边界。读取/创建使用显式绝对路径，拒绝链接。manifest/票据包含真实本地路径，只能留本地 private 目录；`Report`、`Reservation`、固定错误码不含路径、账户、代理凭据或卷标识。`PrivateManifest` 故意是本地管理接口，禁止作为 support 输出。

`ValidateDedicatedDirectory` 是安装器在新、未归属目录写 owner / ACL 前使用的同一份纯路径策略，manifest DIRECTORY 校验也复用它。它拒绝桌面、下载、文档等共享目录、文件系统/驱动根、当前用户 home 和直接 `Users/<name>` / `home/<name>` 用户根，允许其下的专用产品子目录。不创建或扫描目录、不修改 ACL，也不证明目录归属或排除链接；那些真实检查仍需分别执行。适配器对已验证 owner 的旧安装先按正常复用路径处理。

`Measure` 不创建文件或预留，对注册资源进行两次稳定快照；只取自己目录和单文件所需元数据，不扫描共享父目录。时间变化、未知状态不会被第二次结果无条件抹掉。

`Reserve` 只支持明确登记为 writable 的 **目录内新文件**。目的 `DATA` / `CACHE` / `UPDATE_STAGING` / `RECOVERY_BACKUP` 分别要求 data/cache/update/recovery 角色以 `RESOURCE` 或带证据的 `COLOCATED` 显式授权这个 resource；不会仅从物理 root 的 kind 猜测权限。`EMBEDDED` 和 `NOT_USED_BY_BUILD` 不授权写入。父目录必须已经存在、目标必须不存在，拒绝绝对路径、`..`、别名、未登记资源和程序 FILE 写入。没有覆盖、删除、目录创建或更新交换接口。

## 程序来源升级的受限 CAS

`RebindProgramSource` 只更新已登记、非历史、只读 program FILE 的 path/hash/来源证据。请求必须给出当前 `ManifestDigest()`、新文件预期 SHA-256/来源 Evidence，以及由调用者已核验的旧 installed runtime receipt Evidence。本库记录这些凭据摘要，核验实际文件与容量；不会把摘要存在称为已验证签名或应用收据语义，`RuntimeReceiptVerifiedByCore=false`。

- `Manifest.Revision`（数据根与所有票据绑定的资源版本）和 `LedgerID` 保持不变；独立 `ProgramBindingRevision` 从旧版缺省的 0 递增。路径/hash 正常升级不重建账本、不清零 held/reserved，不允许更改数据目录、预算或排除政策。
- 旧外部 source 同路径被安装器替换时核验新文件；不同路径且旧文件已缺失时，只在其直接父目录仍可达、非链接且卷信息正常的条件下认定该精确文件缺失。旧卷/父目录不可达、旧文件被篡改或路径别名均拒绝，不把未知当删除。
- 不同路径的旧 source 仍存在且匹配原 SHA-256 时，自动附加为 `retained-<bindingID前24位>` 的历史 program FILE（`RetainedOldVersion=true`），不复制、不删除，不扫描共享父目录。旧 installed runtime 在现有 DataRoot 内继续真实计量。最多保留 64 个历史 source，并保留总资源数/元数据大小上限；超限在写前拒绝，不自动清历史文件或备份。
- 新源若是一个路径/hash 完全匹配的历史 FILE，会提升为同一个 active ResourceID、移除重复登记，并将角色中的历史 ID 引用替换为 active ID 后去重。审计条目用 `RetainedPreviousResourceID` / `PromotedResourceID` 记录该转换。其他数据资源不变，物理字节只计一次。
- 在同一 OS 锁下，以新 source、所有其他真实资源、旧 runtime、全部 held 票据做两次稳定计量，并计入新旧 manifest 同时存在的元数据替换峰值与空余余量。已知 `COPYING` 的暂存实际字节加整张票据保守双计；重绑不会清除其故障，正常 `Measure` / 写入仍为 `UNKNOWN`，直到显式恢复。
- 新 manifest 和来源审计历史写入同一个私有临时文件，fsync/读回后再次核对旧 digest，再原子替换。成功返回 `PROGRAM_SOURCE_REBOUND_REOPEN_REQUIRED`；所有旧 Ledger 实例随后拒绝包括票据释放在内的写操作，必须 `Open` 同一个 controlRoot。并发 CAS 仅一个调用能成功。
- 替换前失败保留旧 manifest；完整或不完整的私有 pending 文件会使普通写入明确阻断。`DiscardUncommittedProgramSource` 只能在显式 CAS、完整解析并验证仅此来源转换后删除该未提交的私有元数据提案；不修改资源、票据、旧 runtime 或 recovery。损坏/未知提案留待 review，不自动删。

这不是通用数据覆盖/append/版本交换 API，不代表现有全部安装与更新 writer 已接入；也不提供突然断电或物理设备损坏保证。

## 首次初始化归属与小型绑定元数据恢复

`BootstrapSpec` 包含 `DataResourceID`、`WitnessRelativePath`、`ExpectedLedgerID` 和 `NewControlIdentity os.FileInfo`。首次调用者先独占 `Mkdir` 创建空的私有 controller 并保存本轮创建身份，同时给 manifest 预先分配随机 LedgerID。不能把一个既有目录的确定名字当作归属凭据。

`CreateWithBootstrap` 在写入 controller 的任何初始化文件前，将有界 witness 和 manifest 初始化峰值一起计入预算及卷空余预检。witness 留在已登记的专用 data root 内，包含初始 manifest 摘要/内容、精确 data/control 根路径及本地 native 目录身份、当前 UID 的哈希与 LedgerID；不含代理凭据、Cookie、Token。真实路径和本地证明只留 private 文件，返回状态不含这些内容。controller 正常仍仅有 manifest、lock、reservations 三项。

`ResumeWithBootstrap` 可将 `ExpectedLedgerID` 留空，由完整 witness 验证后发现；它重查当前用户、两个目录的 native 身份、初始 manifest 摘要与数据资源路径。没有 witness、目录被替换、身份不符、未知 controller 文件或坏 witness 都不接管，也不会通过删除目录来重建账本。

- 已完成初始化的有效 ledger 直接返回同一 LedgerID/票据；来源 CAS 后的当前版本也不会被初始 witness 重置为旧源。完整业务 binding 已存在时，产品适配器仍走正常 Open，而非重新初始化。
- 已知 Create 部分中断只允许补齐原来的 reservations/lock，以及字节完全匹配初始 manifest 前缀的私有 manifest；恢复在 OS 锁下重新计量。manifest 不存在但已有 held 票据时保留现场并要求 review，不将原账本当 fresh。
- `InspectBootstrap` 只读检查归属 witness，返回 `OWNED_WITNESS_ONLY`，不打开或初始化 ledger、不释放票据，供可恢复卸载等适配器复用。
- 对绑定文件等 **≤64KiB、Purpose=DATA** 的已知元数据，可用 `FindBootstrapMetadataReservation` 找到原 resource/path/bytes/hash 完全一致的票据，再用完整 expected bytes 调用 `ResumeBootstrapMetadata`。它验证原 stage 在写入 payload 前持久保存的 native file identity，以及现存字节是 expected 的严格前缀；重检真实容量、held 票据和卷空余后续写同一个 stage、发布同一个目标并完成原票。目标已发布且保持同一身份时优先核验并 reconcile。
- stage 非前缀、身份变化或未记录、stage 与 target 双现、计划变化、未知空间/超预算等均保留原票与文件并拒绝。不重置票据、不自动删除未知 stage，不提供大 payload 通用恢复接口。旧票据无 stage identity 时仍可保守计量，但不会猜测其已有文件归属来自动续写。
- witness 本身损坏/部分写入、目录创建与完整 witness 落盘之间的未证明状态，仍需明确 review；不能声称所有存储故障都可自动恢复。测试覆盖进程中断及真实子进程退出恢复，`PowerLossDurabilityAccepted` 仍为 false。

## 预留、写入与恢复

1. 所有合作进程用同一个 ledger 的 OS 文件锁序列化。测量当前文件，计入所有未释放票据，检查设计上限与实际可用空间、安全余量。多个待写挂载域可能共享同一个空闲池（如 APFS container），不能按不同卷标识分别放大空余；因此总待写量必须同时小于每个参与写入域的可用空间。这对真正独立磁盘可能更保守。
2. 新票据持久化并读回后才允许复制。payload 按分配单元向上取整并加一个单元余量；还计入新票据永久记录及阶段更新所需的临时元数据副本。不会假设将来删除旧版/备份来抵扣峰值。
3. `CopyNew` 在同一锁内先写入 `COPYING` 状态，再在**同一个注册资源根**创建私有暂存文件。额外输入字节只读入内存后拒绝，绝不先写超声明长度再报错；逐块检查实际分配，校验完整长度与 SHA-256，fsync 后以不覆盖的 link/unlink 方式发布目标。
   新 stage 在写入 payload 前记录 native file identity。大于 64KiB 的 payload 先设置最终 EOF 再有界写入，以控制 NTFS 顺序增长时的超 EOF 预分配；原 ticket charge 与实际 allocated guard 不放宽。≤64KiB 小型元数据保留其字面前缀以便受限恢复。已用约 15.6MB 真实产品二进制安装验证；异常文件系统分配仍会拒绝并保留现场，不将观察到的预分配大小当作普遍保证。
4. 成功后核验目标，再释放本票据。复制中崩溃、源错误、超量、摘要错误或未提交元数据均保留最坏预留；有时实际暂存与预留会暂时双计，故意保守。不会自动删缓存、恢复备份、旧版、半成品或客户文件。
5. `CancelUnused` 只在对应目标和暂存都不存在时释放票据元数据。`ReconcileCommitted` 只在暂存不存在且目标长度/摘要/分配均核对通过时释放票据元数据。其余情况必须人工 review，不能直接“清零”容量账本。

锁仅协调使用本 API 的合作进程；不能阻止第三方直接写磁盘或手动删除账本。上下文可中止锁等待、复制循环和快照之间的工作；传入的 `io.Reader` 必须能正常返回或自行处理中断，模块不会把无法取消的任意阻塞 reader 变成可取消。这里验证的是进程崩溃恢复，不把 fsync 当作已验证突然断电/物理设备损坏的保证。低可用空间/未知状态只拒绝本次写入，不操作 DNS、Clash、TUN、系统代理、网卡或远控。

## 测试与后续接缝

测试强制 `HONGAI_TEST_ROOT` 为 E/D 等项目绝对目录，不使用用户 profile 的默认临时目录。包含真实 Windows 分配与文件锁、8 个子进程争用预留、多并发复制、复制进程异常退出、显式恢复、低空间/未知空间注入、硬链接/符号链接和未登记写入拒绝。Mac 需要独立原生 runner 执行，交叉编译成功只能说明编译兼容。

实际产品下一步要在每个安装/自更新/日志/缓存/恢复 writer 开始前接入此账本，并在产物/构建凭据中登记真实资源根、静态包含与不使用角色。现有 append/覆盖写入、Mac bundle 更新、OS 安装缓存与 rollback 交换需要各自的事务接缝，不能把本模块当作这些已完成。
