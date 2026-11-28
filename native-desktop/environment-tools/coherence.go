package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const coherenceVersion = "0.1.0-real-facts-preview"

// These are coarse capabilities, never a replacement identity. All platform
// reads describe this machine or this workbench process, not Claude's reads.
type CoherencePlatformFacts struct {
	NativeArch         string   `json:"nativeArch"`
	OSProcessArch      string   `json:"osProcessArch"`
	ArchitectureSource string   `json:"architectureSource"`
	ArchitectureStatus string   `json:"architectureStatus"`
	Translation        string   `json:"translation"`
	MemoryBytes        uint64   `json:"memoryBytes"`
	MemorySource       string   `json:"memorySource"`
	LogicalCPUs        int      `json:"logicalCpus"`
	OSOffsetSeconds    *int     `json:"osOffsetSeconds"`
	Locale             string   `json:"locale"`
	Issues             []string `json:"issues"`
}

type coherenceClientFacts struct {
	Installed              bool   `json:"installed"`
	SignatureVerified      bool   `json:"signatureVerified"`
	Kind                   string `json:"kind"`
	Version                string `json:"version"`
	PackageArchitectures   string `json:"packageArchitectures"`
	IdentityShapeVerified  bool   `json:"identityShapeVerified"`
	ProfileCandidateExists bool   `json:"profileCandidateExists"`
}

type coherenceSnapshot struct {
	ID                      string                 `json:"id"`
	StartedUTC              string                 `json:"startedUtc"`
	CompletedUTC            string                 `json:"completedUtc"`
	Platform                string                 `json:"platform"`
	WorkbenchArch           string                 `json:"workbenchArch"`
	Hardware                CoherencePlatformFacts `json:"hardware"`
	Client                  coherenceClientFacts   `json:"client"`
	ClientObservationStatus string                 `json:"clientObservationStatus"`
	TimeZone                string                 `json:"timeZone"`
	ProcessOffsetSeconds    int                    `json:"processOffsetSeconds"`
	TZOverridePresent       bool                   `json:"tzOverridePresent"`
}

type coherenceRule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	Scope    string `json:"scope"`
	NextStep string `json:"nextStep"`
}

type coherenceReport struct {
	Schema                  string              `json:"schema"`
	Version                 string              `json:"version"`
	RunID                   string              `json:"runId"`
	GeneratedUTC            string              `json:"generatedUtc"`
	EvidenceOrigin          string              `json:"evidenceOrigin"`
	Result                  string              `json:"result"`
	Counts                  map[string]int      `json:"counts"`
	Samples                 []coherenceSnapshot `json:"samples"`
	Rules                   []coherenceRule     `json:"rules"`
	FullEnvironmentAccepted bool                `json:"fullEnvironmentAccepted"`
	TargetClientReadback    bool                `json:"targetClientReadback"`
	HardwareIdentityChanged bool                `json:"hardwareIdentityChanged"`
	HostNetworkChanged      bool                `json:"hostNetworkChanged"`
	AuthenticationRead      bool                `json:"authenticationRead"`
	AuthenticationChanged   bool                `json:"authenticationChanged"`
	ClientLaunched          bool                `json:"clientLaunched"`
	CoverageNotes           []string            `json:"coverageNotes"`
}

func coherenceSafeToken(value string, limit int) string {
	if len(value) > limit {
		return "UNKNOWN"
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_+./: ()-]*$`).MatchString(value) {
		return "UNKNOWN"
	}
	return value
}

func coherenceIdentityShape(platform string, client OfficialClient) bool {
	if platform == "windows" {
		return regexp.MustCompile(`^Claude_pzs8sxrjxfjjc![A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).MatchString(client.ApplicationID)
	}
	return platform == "darwin" && client.ApplicationID == "com.anthropic.claudefordesktop"
}

func collectCoherenceSnapshot(parent context.Context) coherenceSnapshot {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	r := coherenceSnapshot{ID: randomName(), StartedUTC: time.Now().UTC().Format(time.RFC3339Nano), Platform: runtime.GOOS, WorkbenchArch: runtime.GOARCH}
	r.Hardware = collectCoherencePlatform(ctx)
	c, tz, err := discoverOfficialClient(ctx)
	r.ClientObservationStatus = safeEnvironmentCode(err)
	if err == nil {
		r.Client = coherenceClientFacts{Installed: c.Installed, SignatureVerified: c.Verified, Kind: coherenceSafeToken(c.Kind, 80),
			Version: coherenceSafeToken(c.Version, 64), PackageArchitectures: coherenceSafeToken(c.Architecture, 80),
			IdentityShapeVerified: coherenceIdentityShape(runtime.GOOS, c), ProfileCandidateExists: c.ProfileExists}
	}
	r.TimeZone = coherenceSafeToken(tz, 100)
	r.ProcessOffsetSeconds = func() int { _, offset := time.Now().Zone(); return offset }()
	_, r.TZOverridePresent = os.LookupEnv("TZ")
	r.CompletedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	return r
}

func coherenceKnownArch(value string) bool {
	return value == "amd64" || value == "arm64" || value == "386"
}

func coherenceClientArches(value string) map[string]bool {
	r := make(map[string]bool)
	for _, part := range strings.FieldsFunc(strings.ToLower(value), func(c rune) bool { return c == ' ' || c == ',' || c == '+' || c == '/' }) {
		switch part {
		case "x64", "amd64", "cpuamd64":
			r["amd64"] = true
		case "x86", "386", "cpui386", "cpu386":
			r["386"] = true
		case "arm64", "cpuarm64":
			r["arm64"] = true
		}
	}
	return r
}

func coherenceClientMetadataComplete(c coherenceClientFacts) bool {
	return c.Installed && c.SignatureVerified && c.IdentityShapeVerified && c.Kind != "" && c.Kind != "UNKNOWN" && regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,12}){1,3}$`).MatchString(c.Version)
}

func coherenceSamplesComplete(samples []coherenceSnapshot) bool {
	if len(samples) != 2 || samples[0].ID == "" || samples[1].ID == "" || samples[0].ID == samples[1].ID {
		return false
	}
	var previousEnd, firstStart time.Time
	for i, sample := range samples {
		start, e1 := time.Parse(time.RFC3339Nano, sample.StartedUTC)
		end, e2 := time.Parse(time.RFC3339Nano, sample.CompletedUTC)
		if e1 != nil || e2 != nil || end.Before(start) || end.Sub(start) > 45*time.Second || i > 0 && start.Before(previousEnd) {
			return false
		}
		if i == 0 {
			firstStart = start
		}
		previousEnd = end
	}
	return previousEnd.Sub(firstStart) <= 90*time.Second
}

func evaluateCoherence(samples []coherenceSnapshot, origin string) coherenceReport {
	r := coherenceReport{Schema: "hongai.real-coherence.v1", Version: coherenceVersion, RunID: randomName(), GeneratedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		EvidenceOrigin: origin, Samples: samples, Counts: map[string]int{"PASS": 0, "FAIL": 0, "REVIEW": 0, "UNKNOWN": 0, "INFO": 0, "NOT_TESTED": 0},
		Rules: []coherenceRule{}, CoverageNotes: []string{
			"只核对本机原生事实、工作台进程与官方安装包元数据；不替换设备、地区或应用身份。",
			"安装包架构不是正在运行的 Claude 进程架构；资料目录候选存在不证明已登录或会话连续。",
			"两次采样只支持本次观察窗口，不能替代长时间运行、升级或开关机验收。",
			"未请求 IP 检测网站或运行代理探测；操作系统的签名验证服务可能按自身策略联网。",
			"本次不读取 Cookie、Token、聊天、项目正文、序列号、MAC 或网卡地址；不自动修改配置。",
		}}
	add := func(id, title, status, reason, scope, next string) {
		r.Rules = append(r.Rules, coherenceRule{id, title, status, reason, scope, next})
		r.Counts[status]++
	}
	if origin != "LOCAL_REAL_READ_ONLY_CAPTURE" && origin != "SYNTHETIC_TEST" {
		r.EvidenceOrigin = "UNKNOWN_ORIGIN_REJECTED"
		add("R00", "采集来源完整性", "UNKNOWN", "采集来源不属于支持的本机实测或明确合成测试，停止关系判断。", "EVIDENCE_ORIGIN", "使用本机原生检查入口重新采集。")
		r.Result = "INSUFFICIENT_EVIDENCE"
		return r
	}
	if !coherenceSamplesComplete(samples) {
		add("R00", "双采样完整性", "UNKNOWN", "采样缺失、重复、时间不完整或时间窗矛盾，不能据此判定稳定。", "COLLECTION_WINDOW", "保留当前状态，在本机普通用户下重新采集。")
		r.Result = "INSUFFICIENT_EVIDENCE"
		return r
	}
	a, b := samples[0], samples[1]
	h := b.Hardware
	abiConflict := func(s coherenceSnapshot) bool {
		return s.Hardware.ArchitectureStatus == "OBSERVED" && coherenceKnownArch(s.Hardware.OSProcessArch) && coherenceKnownArch(s.WorkbenchArch) && s.Hardware.OSProcessArch != s.WorkbenchArch
	}
	if abiConflict(a) || abiConflict(b) {
		add("R01", "工作台进程 ABI 读回", "FAIL", "系统报告的当前进程架构与工作台编译架构不同。", "WORKBENCH_PROCESS_ONLY", "保留报告，核对二进制和采集器；不要据此修改硬件标识。")
	} else if a.Hardware.ArchitectureStatus != "OBSERVED" || !coherenceKnownArch(a.Hardware.OSProcessArch) || !coherenceKnownArch(a.WorkbenchArch) || h.ArchitectureStatus != "OBSERVED" || !coherenceKnownArch(h.OSProcessArch) || !coherenceKnownArch(b.WorkbenchArch) {
		add("R01", "工作台进程 ABI 读回", "UNKNOWN", "缺少当前工作台进程的原生 ABI 证据。", "WORKBENCH_PROCESS_ONLY", "核对系统 API 可用性；不得使用子进程架构代替。")
	} else {
		add("R01", "工作台进程 ABI 读回", "PASS", "当前进程的系统读回与编译架构一致。", "WORKBENCH_PROCESS_ONLY", "保留该版本的验证记录。")
	}
	validExecution := func(f CoherencePlatformFacts) bool {
		return f.NativeArch == f.OSProcessArch && f.Translation == "NATIVE" || f.NativeArch != f.OSProcessArch && f.Translation == "TRANSLATED"
	}
	if a.Hardware.ArchitectureStatus != "OBSERVED" || !coherenceKnownArch(a.Hardware.NativeArch) || !coherenceKnownArch(a.Hardware.OSProcessArch) || h.ArchitectureStatus != "OBSERVED" || !coherenceKnownArch(h.NativeArch) || !coherenceKnownArch(h.OSProcessArch) {
		add("R02", "宿主与工作台执行模式", "UNKNOWN", "宿主或当前进程架构未完整读取。", "HOST_AND_WORKBENCH", "补充原生读取后再判断。")
	} else if validExecution(a.Hardware) && validExecution(h) {
		add("R02", "宿主与工作台执行模式", "PASS", "两次采样的执行关系均有原生或兼容执行证据，不要求两个架构字段强行相同。", "HOST_AND_WORKBENCH", "不把工作台的执行模式套用到 Claude。")
	} else {
		add("R02", "宿主与工作台执行模式", "REVIEW", "当前执行关系缺少完整解释，不能只按字段相等判断。", "HOST_AND_WORKBENCH", "核对当前进程的兼容层状态。")
	}
	if b.ClientObservationStatus != "SUCCESS" || !b.Client.Installed {
		add("R03", "官方客户端安装身份", "UNKNOWN", "没有获得受支持安装形态的完整官方客户端记录；不等于全机未安装。", "SUPPORTED_INSTALL_METADATA", "从官方入口安装或核对发现范围；Windows Win32 单列适配。")
	} else if b.Client.SignatureVerified && b.Client.IdentityShapeVerified {
		add("R03", "官方客户端安装身份", "PASS", "已读取的安装记录具有预期官方身份和有效签名。", "SUPPORTED_INSTALL_METADATA", "未运行该客户端；更新后需重新读取。")
	} else {
		add("R03", "官方客户端安装身份", "REVIEW", "签名或安装身份未验证通过，不能把安装记录当成已确认的官方客户端。", "SUPPORTED_INSTALL_METADATA", "核对来源、系统验签及安装记录；不要关闭验签。")
	}
	arches := coherenceClientArches(b.Client.PackageArchitectures)
	if b.ClientObservationStatus != "SUCCESS" || !b.Client.Installed || h.ArchitectureStatus != "OBSERVED" || !coherenceKnownArch(h.NativeArch) || len(arches) == 0 {
		add("R04", "安装包与宿主架构", "UNKNOWN", "缺少已安装包的可识别架构或宿主架构。", "PACKAGE_SLICES_NOT_ACTIVE_CLIENT_PROCESS", "补充包元数据，不猜测正在运行的客户端架构。")
	} else if arches[h.NativeArch] || b.Platform == "windows" && h.NativeArch == "amd64" && arches["386"] {
		add("R04", "安装包与宿主架构", "PASS", "安装包含本机可用的原生或 Windows x86 兼容架构。", "PACKAGE_SLICES_NOT_ACTIVE_CLIENT_PROCESS", "实际选择的进程架构与启动结果另行验证。")
	} else if h.NativeArch == "arm64" && (arches["amd64"] || b.Platform == "windows" && arches["386"]) {
		add("R04", "安装包与宿主架构", "REVIEW", "该包可能依赖系统兼容层；工作台转译证据不能证明客户端兼容。", "PACKAGE_SLICES_NOT_ACTIVE_CLIENT_PROCESS", "在该机器上独立验证客户端的受支持启动。")
	} else {
		add("R04", "安装包与宿主架构", "FAIL", "已识别的包架构不属于当前宿主可确认的执行组合。", "PACKAGE_SLICES_NOT_ACTIVE_CLIENT_PROCESS", "获取适配本机架构的官方版本。")
	}
	offsetConflict := func(s coherenceSnapshot) bool {
		return s.Hardware.OSOffsetSeconds != nil && *s.Hardware.OSOffsetSeconds != s.ProcessOffsetSeconds
	}
	if offsetConflict(a) || offsetConflict(b) {
		add("R05", "系统时区与进程时钟", "REVIEW", "系统与工作台当前 UTC 偏移不同，可能存在进程环境覆盖。", "CURRENT_OFFSET_NOT_GEOGRAPHIC_IDENTITY", "核对用户偏好和 TZ 环境变量；本工具不改设置。")
	} else if a.Hardware.OSOffsetSeconds == nil || h.OSOffsetSeconds == nil {
		add("R05", "系统时区与进程时钟", "UNKNOWN", "缺少独立系统 UTC 偏移读回。", "CURRENT_OFFSET_NOT_GEOGRAPHIC_IDENTITY", "保留未知，不用时区字符串推断实际位置。")
	} else if *h.OSOffsetSeconds == b.ProcessOffsetSeconds && *a.Hardware.OSOffsetSeconds == a.ProcessOffsetSeconds {
		add("R05", "系统时区与进程时钟", "PASS", "两次采样中系统与工作台 UTC 偏移分别一致；不代表两个时区永久相同。", "CURRENT_OFFSET_NOT_GEOGRAPHIC_IDENTITY", "夏令时或环境变量变化后重新观察。")
	}
	if a.Hardware.ArchitectureStatus != "OBSERVED" || h.ArchitectureStatus != "OBSERVED" || a.Hardware.MemoryBytes == 0 || h.MemoryBytes == 0 || a.Hardware.LogicalCPUs < 1 || h.LogicalCPUs < 1 {
		add("R06", "连续硬件能力采样", "UNKNOWN", "宿主架构、内存总量或逻辑 CPU 中存在缺测。", "TWO_SNAPSHOTS_COARSE_CAPABILITIES", "补充缺测来源；不使用自由内存替代总内存。")
	} else if a.Platform != b.Platform || a.WorkbenchArch != b.WorkbenchArch || a.Hardware.OSProcessArch != h.OSProcessArch || a.Hardware.NativeArch != h.NativeArch || a.Hardware.MemoryBytes != h.MemoryBytes || a.Hardware.LogicalCPUs != h.LogicalCPUs {
		add("R06", "连续硬件能力采样", "REVIEW", "两次采样能力值变化，需要解释热插拔、系统约束或采集差异。", "TWO_SNAPSHOTS_COARSE_CAPABILITIES", "复核原始来源；不要生成固定的虚假设备值。")
	} else {
		add("R06", "连续硬件能力采样", "PASS", "两次真实采样的粗粒度宿主能力保持一致。", "TWO_SNAPSHOTS_COARSE_CAPABILITIES", "本结论不覆盖设备唯一标识或 Claude 内部读回。")
	}
	if a.ClientObservationStatus != "SUCCESS" || b.ClientObservationStatus != "SUCCESS" || !coherenceClientMetadataComplete(a.Client) || !coherenceClientMetadataComplete(b.Client) {
		add("R07", "客户端版本与身份连续性", "UNKNOWN", "缺少两次完整验签且版本可比较的客户端安装记录。", "TWO_INSTALL_METADATA_SNAPSHOTS", "安装发现完成后重新采集。")
	} else if a.Client.Kind == b.Client.Kind && a.Client.Version == b.Client.Version && a.Client.PackageArchitectures == b.Client.PackageArchitectures && a.Client.SignatureVerified == b.Client.SignatureVerified && a.Client.IdentityShapeVerified == b.Client.IdentityShapeVerified {
		add("R07", "客户端版本与身份连续性", "PASS", "本次窗口中版本、包架构和安装身份读回稳定。", "TWO_INSTALL_METADATA_SNAPSHOTS", "不将元数据稳定等同于登录态持续有效。")
	} else {
		add("R07", "客户端版本与身份连续性", "REVIEW", "采样期间安装记录发生变化，可能正在更新。", "TWO_INSTALL_METADATA_SNAPSHOTS", "更新结束后重新核对，不自动清理资料。")
	}
	if a.TimeZone == "" || b.TimeZone == "" || a.TimeZone == "UNKNOWN" || b.TimeZone == "UNKNOWN" || a.Hardware.Locale == "" || h.Locale == "" || h.Locale == "UNKNOWN" || a.Hardware.Locale == "UNKNOWN" {
		add("R08", "地区偏好采样连续性", "UNKNOWN", "时区或区域格式存在缺测。", "USER_PREFERENCES_ONLY", "保留实际偏好，补充读取；不据此判定用户所在地。")
	} else if a.TimeZone == b.TimeZone && a.Hardware.Locale == h.Locale && a.ProcessOffsetSeconds == b.ProcessOffsetSeconds {
		add("R08", "地区偏好采样连续性", "PASS", "本次窗口中用户的时区、区域格式与时钟偏移稳定。", "USER_PREFERENCES_ONLY", "语言、旅行和远程工作可与出口地区不同，不强行改成相同。")
	} else {
		add("R08", "地区偏好采样连续性", "REVIEW", "采样期间偏好或时钟偏移变化，需要按真实操作解释。", "USER_PREFERENCES_ONLY", "核对是否发生正常偏好变更或夏令时切换。")
	}
	add("R09", "资料目录与登录状态", "INFO", "目录候选只做存在性检查；不读取认证内容，也不据此证明已登录。", "DIRECTORY_EXISTENCE_ONLY", "由客户在官方界面确认自己的正常会话。")
	add("R10", "硬件档次与语言偏好", "INFO", "设备档次、用户语言与出口国家不构成必然对应关系，不制造推断性矛盾。", "NO_DEMOGRAPHIC_INFERENCE", "保留实际硬件与用户偏好。")
	add("R11", "Claude 实际读取信号", "NOT_TESTED", "本工具没有接入官方客户端的内部读取路径。", "TARGET_PROCESS_READBACK_UNAVAILABLE", "需要受支持的诊断接口或明确的客户端证据；不注入或篡改身份。")
	add("R12", "全部网络请求覆盖", "NOT_TESTED", "没有执行代理、DNS、UDP 或目标进程持续网络验收。", "NO_NETWORK_PROBE_OR_ENFORCEMENT", "使用独立且可恢复的网络验收，不影响远控。")
	add("R13", "工具返回信息范围", "NOT_TESTED", "没有执行实际 MCP 或其他工具任务。", "NO_TOOL_BUSINESS_EXECUTION", "按具体工具与明确字段验证业务正确性和隐私范围。")
	add("R14", "登录态与业务连续性", "NOT_TESTED", "没有登录、启动或操作客户账号；不能由本次采样推断。", "NO_ACCOUNT_BUSINESS_TEST", "由客户自行完成正常聊天、下载和重开观察。")
	r.Result = "OBSERVED_RELATIONS_CONSISTENT_WITH_GAPS"
	if r.Counts["PASS"] == 0 {
		r.Result = "INSUFFICIENT_EVIDENCE"
	}
	if r.Counts["REVIEW"] > 0 {
		r.Result = "REVIEW_REQUIRED"
	}
	if r.Counts["FAIL"] > 0 {
		r.Result = "OBSERVED_CONTRADICTION_FOUND"
	}
	return r
}

func executeCoherence(args []string) error {
	flags := flag.NewFlagSet("coherence", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	output := flags.String("output", "", "Dedicated absolute reports directory")
	open := flags.Bool("open", false, "Open saved offline report in the default browser")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("COHERENCE_ARGUMENTS_INVALID")
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		return errors.New("WINDOWS_OR_MACOS_REQUIRED")
	}
	if err := assertCustomerIdentity(); err != nil {
		return err
	}
	// Reserve dedicated output before collection. Windows inherits the caller's
	// parent ACL; mode 0700/0600 alone is not a Windows privacy guarantee.
	// No network or client settings
	// are read from or written to this independent output directory.
	directory, err := reserveCoherenceDirectory(*output)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	report, err := collectRealCoherenceReport(ctx)
	if err != nil {
		return err
	}
	path, err := saveCoherenceReport(directory, report)
	if err != nil {
		return err
	}
	opened := false
	if *open {
		opened = openCoherenceReport(path) == nil
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": report.Result, "reportPath": path, "counts": report.Counts, "browserOpenRequested": opened,
		"fullEnvironmentAccepted": false, "hostNetworkChanged": false, "authenticationChanged": false, "scope": "REAL_FACTS_RELATION_CHECK_ONLY"})
}

func collectRealCoherenceReport(parent context.Context) (coherenceReport, error) {
	ctx, end := context.WithTimeout(parent, 80*time.Second)
	defer end()
	if ctx.Err() != nil {
		return coherenceReport{}, errors.New("COHERENCE_COLLECTION_CANCELLED")
	}
	samples := []coherenceSnapshot{collectCoherenceSnapshot(ctx)}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return coherenceReport{}, errors.New("COHERENCE_COLLECTION_CANCELLED")
	case <-timer.C:
	}
	samples = append(samples, collectCoherenceSnapshot(ctx))
	if ctx.Err() != nil {
		return coherenceReport{}, errors.New("COHERENCE_COLLECTION_CANCELLED")
	}
	return evaluateCoherence(samples, "LOCAL_REAL_READ_ONLY_CAPTURE"), nil
}

func coherenceDisplayResult(value string) string {
	switch value {
	case "OBSERVED_RELATIONS_CONSISTENT_WITH_GAPS":
		return "已观测关系一致 · 仍有未覆盖项"
	case "REVIEW_REQUIRED":
		return "发现需要复核的关系"
	case "OBSERVED_CONTRADICTION_FOUND":
		return "发现实际读回矛盾"
	default:
		return "证据不足"
	}
}

func coherenceStatusLabel(value string) string {
	return map[string]string{"PASS": "本项一致", "FAIL": "发现矛盾", "REVIEW": "需要复核", "UNKNOWN": "缺少证据", "INFO": "范围说明", "NOT_TESTED": "未测试"}[value]
}

func coherenceCapacity(value uint64) string {
	if value == 0 {
		return "未知"
	}
	return fmt.Sprintf("%.2f GiB", float64(value)/(1024*1024*1024))
}
