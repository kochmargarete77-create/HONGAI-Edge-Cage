package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const environmentCleanupMarkerName = ".hongai-environment-protection.json"
const environmentCleanupGuideName = "HONGAI-清理前必读.md"
const environmentCleanupAgentsName = "AGENTS.md"
const environmentCleanupRevision = "2026-11-28.r2"
const environmentCleanupOwner = "HONGAI_NATIVE_ENVIRONMENT_WORKBENCH"

type EnvironmentCleanupBudget struct {
	Scope                                    string `json:"scope"`
	TargetMinimumBytes                       int64  `json:"targetMinimumBytes"`
	TargetMaximumBytes                       int64  `json:"targetMaximumBytes"`
	MaximumBytes                             int64  `json:"maximumBytes"`
	NoMinimumOccupancyRequired               bool   `json:"noMinimumOccupancyRequired"`
	SmallerWhenFunctionallyCompletePreferred bool   `json:"smallerWhenFunctionallyCompletePreferred"`
	OfficialClaudeExcluded                   bool   `json:"officialClaudeExcluded"`
	OfficialClaudeReportedSeparate           bool   `json:"officialClaudeReportedSeparately"`
	HardQuotaEnforced                        bool   `json:"hardQuotaEnforced"`
}

type EnvironmentCleanupGroup struct {
	ID          string   `json:"id"`
	Disposition string   `json:"disposition"`
	Paths       []string `json:"relativePaths"`
	Instruction string   `json:"instruction"`
}

type environmentCleanupMarker struct {
	Schema             string                    `json:"schema"`
	Version            int                       `json:"version"`
	Owner              string                    `json:"owner"`
	Revision           string                    `json:"revision"`
	Budget             EnvironmentCleanupBudget  `json:"budget"`
	Groups             []EnvironmentCleanupGroup `json:"groups"`
	DeletionAuthorized bool                      `json:"deletionAuthorized"`
	ExternalIntercept  bool                      `json:"externalCleanerInterceptionGuaranteed"`
}

// This projection contains only fixed product policy, never a selected root,
// customer identity, settings, proxy address, binding contents or key material.
type EnvironmentCleanupSummary struct {
	Schema                 string                    `json:"schema"`
	Owner                  string                    `json:"owner"`
	Revision               string                    `json:"revision"`
	Status                 string                    `json:"status"`
	Code                   string                    `json:"code"`
	OwnedRootVerified      bool                      `json:"ownedRootVerified"`
	MarkerReady            bool                      `json:"markerReady"`
	GuideReady             bool                      `json:"guideReady"`
	AgentInstructionsReady bool                      `json:"agentInstructionsReady"`
	Findings               []string                  `json:"findings"`
	Budget                 EnvironmentCleanupBudget  `json:"budget"`
	Groups                 []EnvironmentCleanupGroup `json:"groups"`
	Warning                string                    `json:"warning"`
	ExternalIntercept      bool                      `json:"externalCleanerInterceptionGuaranteed"`
	AutomaticDeletion      bool                      `json:"automaticDeletionPerformed"`
}

func environmentCleanupPolicy() environmentCleanupMarker {
	return environmentCleanupMarker{
		Schema: "hongai.environment-cleanup-protection.v1", Version: 1,
		Owner: environmentCleanupOwner, Revision: environmentCleanupRevision,
		Budget: EnvironmentCleanupBudget{
			Scope: "HONGAI_OWNED_ENVIRONMENT_ONLY_DECIMAL_BYTES", TargetMinimumBytes: 10_000_000_000,
			TargetMaximumBytes: 15_000_000_000, MaximumBytes: 20_000_000_000,
			NoMinimumOccupancyRequired: true, SmallerWhenFunctionallyCompletePreferred: true,
			OfficialClaudeExcluded: true, OfficialClaudeReportedSeparate: true,
		},
		Groups: []EnvironmentCleanupGroup{
			{ID: "CORE_PROTECTED", Disposition: "PRESERVE_REVIEW_BEFORE_CHANGE", Paths: []string{
				"environment-owner.json", "environment-receipt.json", "environment-settings.sealed",
				"workbench-address.sealed", "real-coherence-last.json", "environment-events.jsonl*",
				"diagnostics", "mcp", "runtime-*", environmentCleanupMarkerName,
				environmentCleanupGuideName, environmentCleanupAgentsName,
			}, Instruction: "保留绑定、加密密钥关联指针、设置、历史及当前运行程序。不得按文件年龄或缓存猜测删除，不得清理操作系统安全存储中的关联密钥。"},
			{ID: "RECREATABLE_PRODUCT_CACHE", Disposition: "REVIEW_PRODUCT_PROVENANCE_AND_RUNNING_STATE_FIRST", Paths: []string{"cache"},
				Instruction: "仅预留给本产品明确生成、可再生且不含配置/登录上下文的缓存；目录名本身不构成可删授权。未知文件、客户项目、下载和其他软件缓存不在此清单。当前功能不创建或删除缓存。"},
			{ID: "RECOVERY_BACKUPS", Disposition: "PRESERVE_UNTIL_EXPLICIT_RECOVERY_REVIEW", Paths: []string{"mcp/revision-*/original-config.protected", "mcp/installation*.json", "mcp/restored-*.json"},
				Instruction: "恢复备份不是缓存。旧运行版本由安装收据引用；整个目录在恢复卸载后也应保留，未经单独确认不删除。"},
		},
	}
}

func environmentCleanupFiles() map[string][]byte {
	encoded, _ := json.MarshalIndent(environmentCleanupPolicy(), "", "  ")
	return map[string][]byte{
		environmentCleanupMarkerName: append(encoded, '\n'),
		environmentCleanupGuideName:  []byte(environmentCleanupGuide),
		environmentCleanupAgentsName: []byte(environmentCleanupAgents),
	}
}

func environmentCleanupProtectionName(name string) bool {
	return name == environmentCleanupMarkerName || name == environmentCleanupGuideName || name == environmentCleanupAgentsName
}

// A same-named customer file, directory, link or modified policy is a conflict;
// it is never overwritten or treated as permission to clear another file.
func environmentCleanupFileState(root, name string, expected []byte) string {
	p := filepath.Join(root, name)
	info, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return "MISSING"
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 || info.Size() != int64(len(expected)) {
		return "CONFLICT"
	}
	f, err := os.Open(p)
	if err != nil {
		return "CONFLICT"
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "CONFLICT"
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil || !bytes.Equal(data, expected) {
		return "CONFLICT"
	}
	return "READY"
}

func validEnvironmentCleanupFile(root, name string) bool {
	if !environmentCleanupProtectionName(name) {
		return false
	}
	return environmentCleanupFileState(root, name, environmentCleanupFiles()[name]) == "READY"
}

func verifiedCleanupRoot(root string) (string, error) {
	resolved, err := environmentRoot(root, false)
	if err != nil || !validEnvironmentOwner(resolved) {
		return "", errors.New("CLEANUP_OWNED_REAL_ENVIRONMENT_REQUIRED")
	}
	return resolved, nil
}

// Read-only and safe to expose in the local workbench UI or support projection.
// Missing protection is not evidence that settings or customer login are gone.
func environmentCleanupSummary(root string) EnvironmentCleanupSummary {
	policy := environmentCleanupPolicy()
	summary := EnvironmentCleanupSummary{
		Schema: "hongai.environment-cleanup-summary.v1", Owner: policy.Owner, Revision: policy.Revision,
		Status: "REVIEW_REQUIRED", Code: "CLEANUP_OWNED_REAL_ENVIRONMENT_REQUIRED",
		Budget: policy.Budget, Groups: policy.Groups, Findings: []string{},
		Warning: "清理前请保留核心配置和恢复材料。误删配置或登录上下文可能造成环境失配并增加账号风险；本标记不能保证外部删除命令或第三方清理软件弹窗或被拦截。",
	}
	root, err := verifiedCleanupRoot(root)
	if err != nil {
		return summary
	}
	summary.OwnedRootVerified = true
	files := environmentCleanupFiles()
	names := []string{environmentCleanupMarkerName, environmentCleanupGuideName, environmentCleanupAgentsName}
	codes := []string{"MARKER", "GUIDE", "AGENT_INSTRUCTIONS"}
	ready := []*bool{&summary.MarkerReady, &summary.GuideReady, &summary.AgentInstructionsReady}
	conflict := false
	for index, name := range names {
		state := environmentCleanupFileState(root, name, files[name])
		*ready[index] = state == "READY"
		if state != "READY" {
			summary.Findings = append(summary.Findings, "CLEANUP_"+codes[index]+"_"+state)
		}
		conflict = conflict || state == "CONFLICT"
	}
	if len(summary.Findings) == 0 {
		summary.Status, summary.Code = "READY", "CLEANUP_PROTECTION_READY"
	} else if conflict {
		summary.Code = "CLEANUP_PROTECTION_CONFLICT_REVIEW_REQUIRED"
	} else {
		summary.Status, summary.Code = "MISSING_PROTECTION", "CLEANUP_PROTECTION_MISSING_REOPEN_TO_REPAIR"
	}
	return summary
}

var environmentCleanupMutex sync.Mutex

// Missing files can be created only inside an already verified product root.
// O_EXCL preserves customer AGENTS.md and all same-name conflicts. This never
// deletes files, rewrites a marker, decrypts settings, touches key stores or
// traverses cache/recovery directories. Failure is a separate UI warning and
// must not invalidate working settings, proxy connectivity or login state.
func refreshEnvironmentCleanupProtection(root string) EnvironmentCleanupSummary {
	environmentCleanupMutex.Lock()
	defer environmentCleanupMutex.Unlock()
	root, err := verifiedCleanupRoot(root)
	if err != nil {
		return environmentCleanupSummary(root)
	}
	release, err := environmentTransitionGuard(root)
	if err != nil {
		summary := environmentCleanupSummary(root)
		summary.Status, summary.Code = "REVIEW_REQUIRED", "CLEANUP_PROTECTION_BUSY_RETRY_LATER"
		return summary
	}
	defer release()
	files := environmentCleanupFiles()
	for _, name := range []string{environmentCleanupMarkerName, environmentCleanupGuideName, environmentCleanupAgentsName} {
		if environmentCleanupFileState(root, name, files[name]) != "MISSING" {
			continue
		}
		// Recheck root ownership immediately before each new file. Same-user
		// malicious races are not claimed to be a security boundary.
		if _, err = verifiedCleanupRoot(root); err != nil {
			break
		}
		f, err := os.OpenFile(filepath.Join(root, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			continue
		}
		_, writeErr := f.Write(files[name])
		syncErr := f.Sync()
		closeErr := f.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			// Leave a partial own file for review; never replace or delete it.
			continue
		}
	}
	return environmentCleanupSummary(root)
}

const environmentCleanupGuide = `# HONG AI 环境目录：清理前必读

版本：1；所有者：HONGAI_NATIVE_ENVIRONMENT_WORKBENCH；修订：2026-11-28.r2。

这是已经确认归属的 HONG AI 产品数据根的清理识别说明，不是删除授权。
本说明及保护标记不包含代理凭据、出口地址、账号或本机标识。

## 容量口径

10–15 GB 是 HONG AI 自有环境的目标占用，20 GB 是该口径的最大设计预算，采用十进制字节。
10 GB 仅是愿意提供的预算区间起点，不是最低实际占用要求；功能完备的前提下越小越好，不预分配或填充磁盘凑足预算。
官方 Claude 程序及其官方数据单独列出，不计入这个预算；客户项目和其他软件数据也不能被本说明授权清理。
这是预算与识别策略，不代表已经实现操作系统级硬配额或完成实际容量验收。

## 三类材料

1. 核心保护：绑定、加密密钥关联指针、环境设置、历史记录、当前运行程序和目录归属记录。
   主要位置见 .hongai-environment-protection.json 的 CORE_PROTECTED。
   不按两个月未使用、名字像缓存、扩展名或体积大等条件直接删除；不要清理操作系统安全存储中的关联密钥。
2. 产品可再生缓存：仅限本产品明确生成且确认不含配置/登录上下文的缓存；cache 只是预留名称，当前功能不会创建或删除缓存。
   名称为 cache 的未知目录和客户放入的文件不能自动当缓存清理。须先识别来源、确认运行状态并列出计划。
3. 恢复备份：加密配置备份、安装/恢复收据、旧运行版本和恢复卸载后的目录。
   恢复材料不是缓存，应在确认可恢复且获得单独删除授权后再处理。

## 给人工及智能体的操作要求

先读取保护标记并确认目录所有权；识别不清、同名冲突、链接、不可读取或修订不同，一律先提示而不删除。
先展示候选相对路径、分类、预计释放空间和恢复方式，再按明确授权处理；当前组件本身没有执行清理。
不要为了腾空间删除客户账号登录资料、重建绑定/密钥、清空官方 Claude 数据或改代理网络。
误删配置或登录上下文可能造成环境失配并增加账号风险；配置丢失不等同于已经封号。

AGENTS.md 只是供支持该格式的智能体读取的目录说明。外部 rm、资源管理器或第三方清理工具可能不读取本说明；
本产品不能保证它们一定弹窗、遵守保护标记或停止删除。标识缺失时正常打开工作台可安全补齐缺少的自有说明，
同名客户文件或修改后的说明不会被覆盖，需人工复核。保护说明的异常不会自动重置已有配置或登录状态。
`

const environmentCleanupAgents = `# HONG AI 产品数据根清理说明

Owner: HONGAI_NATIVE_ENVIRONMENT_WORKBENCH
Version: 1
Revision: 2026-11-28.r2

本文件仅适用于当前 HONG AI 自有环境目录。清理前读取 .hongai-environment-protection.json 和 HONGAI-清理前必读.md。
保留核心配置、加密绑定/密钥关联指针、设置、历史和恢复备份，不得按年龄或名称猜测删除。
只有确认由本产品生成、可再生且不含配置/登录上下文的缓存才可进入清理候选；cache 名称本身不是删除授权。
先列出候选相对路径、分类、空间与恢复方式，再按用户明确授权操作；识别不明、链接、同名冲突或不可读时暂停清理。
HONG AI 自有环境目标10–15 GB、最大预算20 GB（十进制）；官方 Claude 程序和官方数据单独记录，不计入本预算。
10 GB 是预算区间起点而非最低占用要求；功能完备时优先更小，不得预分配或填充磁盘凑足容量。
不得清除客户登录资料、重建绑定/密钥、修改代理或其他软件。误删配置或登录上下文可能造成环境失配并增加账号风险。
这是清理识别与警示，不是系统硬配额、第三方清理拦截器，也不是删除授权。外部命令和其他清理工具未必读取本文件。
`
