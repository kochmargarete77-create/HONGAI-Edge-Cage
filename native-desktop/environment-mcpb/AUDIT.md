# 原生 MCPB 失效路径审查

本记录只涉及本目录的打包器和已选择 stdio 接口，不代表官方 Claude 已安装、
已实际调用该扩展、已读取模拟硬件信息或已通过账号业务验收。

## 必填路径与真实 runtime

官方开源 MCPB `src/shared/config.ts` 的 `getMcpConfigForManifest` 会在替换变量前
检查 required 项；缺失、null、空字符串、空数组会不生成服务器配置。
对完整的 `args` 数组变量，用户选择值直接成为一个参数，而不是经过 shell。
本 manifest 两项均为 required、multiple=false，无默认路径，直接引用
`${user_config.binding}` 和 `${user_config.data_root}`。

来源：https://github.com/modelcontextprotocol/mcpb/blob/main/src/shared/config.ts

上述是官方公开 resolver 源码核对。测试解析生成 manifest 后执行其真实二进制和参数；
没有冒称本机已运行官方 Claude 的实际安装器、UI 或内部 resolver。
客户端未填写两项时应由官方 UI 保持未连接；如错误值仍被传入，原生 bridge 的
真实路径、文件类型、root 前缀和当前用户解密检查继续拒绝，不会 DIRECT 或无过滤回退。

## 只读 binding 与配置

既有 `loadBinding` 只读取并解密指定 binding，确认其位于指定的已存在真实 dataRoot。
启动不做 install、不重建 binding、不读取其余 Claude 配置。dataRoot 要允许组件写入
计数审计；binding 本身可以只读。测试验证只读 binding 转发后字节不变。

现有原生路径比较仍可能因操作员选择了不同拼写、大小写或链接别名而拒绝；这属于
拒绝启动而非未经保护地放行。选择原准备记录中的真实路径，不通过放宽安全检查修复。
macOS 测试先对批准的测试父目录 realpath，再生成中文与空格的子目录。

## 构建失败不可记成功

- 未给可信 SHA、SHA 不一致、图像架构错误、实际平台不匹配均在执行 version 前拒绝。
- version 必须真实成功返回，并包含明确布尔覆盖标识；缺失字段不能被当成 false。
- version 执行后重读二进制 SHA，变化即拒绝；包内使用已验证的同一字节内容。
- ZIP 逐项读取、完整内容与 CRC 在写入前及落盘后均验证；落盘 SHA 必须一致。
- 输出文件 O_EXCL 创建，既有交付物不覆盖。磁盘写入失败会返回错误；如留下不完整文件，
  必须按符号错误人工检查该明确文件，不得把它当交付物或无条件覆盖。
- `PACKAGING.json` 的官方客户端、硬件模拟、客户配置和发布签名验收标记均保持 false。

## 接入前提与余下验收

客户必须已有同一用户和同一 dataRoot 的 sealed binding。首次准备仍是原生组件已有的
单独授权流程，可能改请求指定的 MCP 配置；此包没有偷偷替客户准备。
新增扩展不会替换既有服务器条目，需通过客户 UI 明确处理重复入口。

真实官方客户端导入、自定义扩展权限、macOS Keychain、企业允许列表及客户端版本兼容
仍由实际客户环境验收。构建与 stdio 测试不把这些未运行项推定通过。

## 第三方许可

包内完整包含 Go BSD 版权/许可、MCPB 上游许可原文和第三方说明；各文件进入
SHA256SUMS。schema 随附许可原文及 SOURCE 仍保留在源码，不将上游过渡条款简化
成单一许可标签，不增加第三方背书暗示。
