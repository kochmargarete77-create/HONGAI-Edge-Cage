# HONG AI capacity core

这是独立、仅 Go 标准库的产品容量账本。尚未接入当前工作台全部安装、日志、恢复或更新写入口，未发布到客户发送区。

## 预算与真实覆盖范围

- 默认愿意分配的预算范围是 **10–15 GB（十进制）**，设计上限 **20 GB**。没有最低占用要求，功能满足时越小越好，不生成填充文件。`MaximumBytes` 可以设置更严格的本地上限，不能高于 20 GB。
- 只计算明确登记为本产品所有的文件/目录，以及账本自身元数据。官方 Claude 程序与数据、客户业务工程必须明确排除；不会遍历排除目录。
- 程序可登记为单个文件（带预期 SHA-256），不会为统计这个文件扫描其 Downloads/Desktop 等共享父目录。目录登记必须是本产品专用目录。程序与依赖可能由构建静态合并，不能虚构六个空目录来充当完整部署。
- program/dependency/data/cache/update/recovery 六个角色必须分别声明：真实资源 `RESOURCE`；有构建证据的静态包含 `EMBEDDED`；有构建证据且本构建不使用的 `NOT_USED_BY_BUILD`。缺角色、缺路径、链接/重解析点、硬链接、未知文件类型、资源重叠、程序摘要变化、计量期间变化或未知卷信息均为 `UNKNOWN`，拒绝新预留。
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
```

`Create` 只初始化选定的、已存在且空的 private control 目录；不创建角色资源目录、不修改已存在程序或资料。初始化自身元数据也先检查角色完整、两次真实资源快照、manifest 新占用预算与控制目录可用空间；未知、空间不足或超限时不会先写账本再报错。控制目录需要部署者提供适当的本地访问权限；它不是对同一用户或管理员的保密边界。读取/创建使用显式绝对路径，拒绝链接。manifest/票据包含真实本地路径，只能留本地 private 目录；`Report`、`Reservation`、固定错误码不含路径、账户、代理凭据或卷标识。`PrivateManifest` 故意是本地管理接口，禁止作为 support 输出。

`Measure` 不创建文件或预留，对注册资源进行两次稳定快照；只取自己目录和单文件所需元数据，不扫描共享父目录。时间变化、未知状态不会被第二次结果无条件抹掉。

`Reserve` 只支持明确登记为 writable 的 data/cache/update/recovery **目录内新文件**。目的分别为 `DATA` / `CACHE` / `UPDATE_STAGING` / `RECOVERY_BACKUP`。父目录必须已经存在、目标必须不存在，拒绝绝对路径、`..`、别名、未登记资源和程序文件写入。没有覆盖、删除、目录创建或更新交换接口。

## 预留、写入与恢复

1. 所有合作进程用同一个 ledger 的 OS 文件锁序列化。测量当前文件，计入所有未释放票据，检查设计上限与实际可用空间、安全余量。多个待写挂载域可能共享同一个空闲池（如 APFS container），不能按不同卷标识分别放大空余；因此总待写量必须同时小于每个参与写入域的可用空间。这对真正独立磁盘可能更保守。
2. 新票据持久化并读回后才允许复制。payload 按分配单元向上取整并加一个单元余量；还计入新票据永久记录及阶段更新所需的临时元数据副本。不会假设将来删除旧版/备份来抵扣峰值。
3. `CopyNew` 在同一锁内先写入 `COPYING` 状态，再在**同一个注册资源根**创建私有暂存文件。额外输入字节只读入内存后拒绝，绝不先写超声明长度再报错；逐块检查实际分配，校验完整长度与 SHA-256，fsync 后以不覆盖的 link/unlink 方式发布目标。
4. 成功后核验目标，再释放本票据。复制中崩溃、源错误、超量、摘要错误或未提交元数据均保留最坏预留；有时实际暂存与预留会暂时双计，故意保守。不会自动删缓存、恢复备份、旧版、半成品或客户文件。
5. `CancelUnused` 只在对应目标和暂存都不存在时释放票据元数据。`ReconcileCommitted` 只在暂存不存在且目标长度/摘要/分配均核对通过时释放票据元数据。其余情况必须人工 review，不能直接“清零”容量账本。

锁仅协调使用本 API 的合作进程；不能阻止第三方直接写磁盘或手动删除账本。上下文可中止锁等待、复制循环和快照之间的工作；传入的 `io.Reader` 必须能正常返回或自行处理中断，模块不会把无法取消的任意阻塞 reader 变成可取消。这里验证的是进程崩溃恢复，不把 fsync 当作已验证突然断电/物理设备损坏的保证。低可用空间/未知状态只拒绝本次写入，不操作 DNS、Clash、TUN、系统代理、网卡或远控。

## 测试与后续接缝

测试强制 `HONGAI_TEST_ROOT` 为 E/D 等项目绝对目录，不使用用户 profile 的默认临时目录。包含真实 Windows 分配与文件锁、8 个子进程争用预留、多并发复制、复制进程异常退出、显式恢复、低空间/未知空间注入、硬链接/符号链接和未登记写入拒绝。Mac 需要独立原生 runner 执行，交叉编译成功只能说明编译兼容。

实际产品下一步要在每个安装/自更新/日志/缓存/恢复 writer 开始前接入此账本，并在产物/构建凭据中登记真实资源根、静态包含与不使用角色。现有 append/覆盖写入、Mac bundle 更新、OS 安装缓存与 rollback 交换需要各自的事务接缝，不能把本模块当作这些已完成。
