//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// This file performs ordinary AppModel activation and read-only OS identity
// checks. It does not execute a WindowsApps EXE directly, inject a provider,
// modify package files, read login state or claim model/hardware consumption.
type windowsOfficialInventoryRecord struct {
	Installed       bool   `json:"installed"`
	Verified        bool   `json:"verified"`
	Version         string `json:"version"`
	Architecture    string `json:"architecture"`
	ID              string `json:"id"`
	Path            string `json:"path"`
	TimeZone        string `json:"timeZone"`
	PackageFullName string `json:"packageFullName"`
}

const windowsOfficialInventoryScript = `$p=Get-AppxPackage -Name Claude|Where-Object {$_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'}|Sort-Object Version -Descending|Select-Object -First 1;$tz=(Get-TimeZone).Id;if(!$p){@{installed=$false;timeZone=$tz}|ConvertTo-Json -Compress;exit 0};$m=Get-AppxPackageManifest -Package $p.PackageFullName;$a=@($m.Package.Applications.Application)|Where-Object {$_.Id -eq 'Claude' -or [IO.Path]::GetFileName([string]$_.Executable) -ieq 'Claude.exe'}|Sort-Object @{Expression={if($_.Id -eq 'Claude'){0}else{1}}}|Select-Object -First 1;if(!$a -or [string]$a.Id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'){throw 'Unexpected application identity'};$root=[IO.Path]::GetFullPath($p.InstallLocation).TrimEnd([IO.Path]::DirectorySeparatorChar);$exe=[IO.Path]::GetFullPath((Join-Path $root $a.Executable));if(-not $exe.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Application path outside package'};$s=Get-AuthenticodeSignature -LiteralPath $exe;$verified=$false;if($s.Status -eq 'Valid' -and $s.SignerCertificate){$n=$s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false);$verified=$n -cin @('Anthropic, PBC','Anthropic PBC')};@{installed=$true;verified=$verified;version=[string]$p.Version;architecture=[string]$p.Architecture;id=$p.PackageFamilyName+'!'+$a.Id;path=$exe;timeZone=$tz;packageFullName=[string]$p.PackageFullName}|ConvertTo-Json -Compress`

func readWindowsOfficialInventory(ctx context.Context) (windowsOfficialInventoryRecord, error) {
	var r windowsOfficialInventoryRecord
	if ctx.Err() != nil {
		return r, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	out, err := windowsEnvironmentCommand(ctx, windowsOfficialInventoryScript, nil).Output()
	if err != nil {
		return r, errors.New("WINDOWS_OFFICIAL_CLIENT_INVENTORY_FAILED")
	}
	if json.Unmarshal(out, &r) != nil {
		return r, errors.New("WINDOWS_INVENTORY_RESPONSE_INVALID")
	}
	return r, nil
}

type windowsProcessIdentity struct {
	PID                 uint32 `json:"pid"`
	ImagePath           string `json:"imagePath"`
	PackageFullName     string `json:"packageFullName,omitempty"`
	ApplicationID       string `json:"applicationId,omitempty"`
	ProcessArchitecture string `json:"processArchitecture"`
	NativeArchitecture  string `json:"nativeArchitecture"`
	Translation         string `json:"translation"`
	Running             bool   `json:"running"`
}

type WindowsActivationReadback struct {
	Schema                    string `json:"schema"`
	Status                    string `json:"status"`
	PID                       uint32 `json:"pid,omitempty"`
	PackageFullName           string `json:"packageFullName,omitempty"`
	ProcessArchitecture       string `json:"processArchitecture,omitempty"`
	NativeArchitecture        string `json:"nativeArchitecture,omitempty"`
	Translation               string `json:"translation,omitempty"`
	ObservedUTC               string `json:"observedUtc"`
	SignatureReverified       bool   `json:"signatureReverified"`
	ProcessIdentityVerified   bool   `json:"processIdentityVerified"`
	ModelConsumed             bool   `json:"modelConsumed"`
	HardwareReadPathsVerified bool   `json:"hardwareReadPathsVerified"`
	AccountRead               bool   `json:"accountRead"`
	HostNetworkModified       bool   `json:"hostNetworkModified"`
}

type windowsActivationOperations struct {
	inventory func(context.Context) (windowsOfficialInventoryRecord, error)
	activate  func(context.Context, string) (uint32, error)
	inspect   func(context.Context, uint32) (windowsProcessIdentity, error)
}

func launchWindowsOfficialClientReadback(ctx context.Context, c OfficialClient) (WindowsActivationReadback, error) {
	return activateWindowsOfficialClient(ctx, c, windowsActivationOperations{inventory: readWindowsOfficialInventory, activate: activateWindowsApplication, inspect: readWindowsProcessIdentity})
}

func windowsArchitectureName(value string) string {
	switch strings.ToLower(value) {
	case "x64", "amd64":
		return "amd64"
	case "arm64":
		return "arm64"
	case "x86", "386":
		return "386"
	}
	return "UNKNOWN"
}

func windowsSameImage(a, b string) bool {
	clean := func(p string) string {
		if strings.HasPrefix(p, `\\?\`) {
			p = strings.TrimPrefix(p, `\\?\`)
		}
		return filepath.Clean(p)
	}
	return filepath.IsAbs(a) && filepath.IsAbs(b) && strings.EqualFold(clean(a), clean(b))
}

func activateWindowsOfficialClient(ctx context.Context, c OfficialClient, ops windowsActivationOperations) (WindowsActivationReadback, error) {
	r := WindowsActivationReadback{Schema: "hongai.windows-activation-readback.v1", Status: "NOT_VERIFIED", ObservedUTC: time.Now().UTC().Format(time.RFC3339Nano)}
	if !c.Installed || !c.Verified || !regexp.MustCompile(`^Claude_pzs8sxrjxfjjc![A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).MatchString(c.ApplicationID) || !filepath.IsAbs(c.Path) || windowsArchitectureName(c.Architecture) == "UNKNOWN" || c.Version == "" {
		return r, errors.New("VERIFIED_REGISTERED_OFFICIAL_CLIENT_REQUIRED")
	}
	if ctx.Err() != nil {
		return r, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	fresh, err := ops.inventory(ctx)
	if err != nil {
		return r, err
	}
	packageParts := regexp.MustCompile(`^Claude_([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_([A-Za-z0-9]+)_[A-Za-z0-9.-]*_pzs8sxrjxfjjc$`).FindStringSubmatch(fresh.PackageFullName)
	if !fresh.Installed || !fresh.Verified || fresh.ID != c.ApplicationID || fresh.Version != c.Version || windowsArchitectureName(fresh.Architecture) != windowsArchitectureName(c.Architecture) || !windowsSameImage(fresh.Path, c.Path) || len(packageParts) != 3 || packageParts[1] != fresh.Version || windowsArchitectureName(packageParts[2]) != windowsArchitectureName(fresh.Architecture) {
		return r, errors.New("OFFICIAL_CLIENT_CHANGED_REFRESH_REQUIRED")
	}
	r.SignatureReverified = true
	if ctx.Err() != nil {
		return r, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	pid, err := ops.activate(ctx, c.ApplicationID)
	if err != nil {
		return r, err
	}
	r.PID = pid
	if pid == 0 {
		return r, errors.New("OFFICIAL_ACTIVATION_RETURNED_NO_PROCESS")
	}
	if ctx.Err() != nil {
		return r, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	identity, err := ops.inspect(ctx, pid)
	if err != nil {
		return r, err
	}
	if ctx.Err() != nil {
		return r, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	if identity.PID != pid || !identity.Running {
		return r, errors.New("OFFICIAL_ACTIVATED_PROCESS_NOT_RUNNING")
	}
	if identity.PackageFullName != fresh.PackageFullName {
		return r, errors.New("OFFICIAL_ACTIVATED_PACKAGE_MISMATCH")
	}
	if !windowsSameImage(identity.ImagePath, fresh.Path) {
		return r, errors.New("OFFICIAL_ACTIVATED_IMAGE_MISMATCH")
	}
	if identity.ApplicationID != "" && identity.ApplicationID != fresh.ID {
		return r, errors.New("OFFICIAL_ACTIVATED_APPLICATION_MISMATCH")
	}
	consistentArchitecture := identity.Translation == "NATIVE" && identity.ProcessArchitecture == identity.NativeArchitecture
	if identity.Translation == "TRANSLATED" {
		consistentArchitecture = (identity.NativeArchitecture == "amd64" && identity.ProcessArchitecture == "386") || (identity.NativeArchitecture == "arm64" && (identity.ProcessArchitecture == "amd64" || identity.ProcessArchitecture == "386"))
	}
	if identity.ProcessArchitecture != windowsArchitectureName(fresh.Architecture) || windowsArchitectureName(identity.NativeArchitecture) != identity.NativeArchitecture || !consistentArchitecture {
		return r, errors.New("OFFICIAL_ACTIVATED_ARCHITECTURE_MISMATCH")
	}
	r.Status = "PROCESS_IDENTITY_VERIFIED_ACCOUNT_TEST_PENDING"
	r.ProcessIdentityVerified = true
	r.PackageFullName = identity.PackageFullName
	r.ProcessArchitecture = identity.ProcessArchitecture
	r.NativeArchitecture = identity.NativeArchitecture
	r.Translation = identity.Translation
	r.ObservedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	return r, nil
}

type windowsActivationManager struct {
	VTable *windowsActivationManagerVTable
}
type windowsActivationManagerVTable struct{ QueryInterface, AddRef, Release, ActivateApplication, ActivateForFile, ActivateForProtocol uintptr }

func activateWindowsApplication(ctx context.Context, aumid string) (uint32, error) {
	if ctx.Err() != nil {
		return 0, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	id, err := syscall.UTF16PtrFromString(aumid)
	if err != nil {
		return 0, errors.New("OFFICIAL_APPMODEL_ID_INVALID")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ole := syscall.NewLazyDLL("ole32.dll")
	hr, _, _ := ole.NewProc("CoInitializeEx").Call(0, 2) // COINIT_APARTMENTTHREADED
	if int32(uint32(hr)) < 0 {
		return 0, errors.New("OFFICIAL_APPMODEL_COM_INITIALIZATION_FAILED")
	}
	defer ole.NewProc("CoUninitialize").Call()
	clsid := syscall.GUID{Data1: 0x45ba127d, Data2: 0x10a8, Data3: 0x46ea, Data4: [8]byte{0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c}}
	iid := syscall.GUID{Data1: 0x2e941141, Data2: 0x7f97, Data3: 0x4756, Data4: [8]byte{0xba, 0x1d, 0x9d, 0xec, 0xde, 0x89, 0x4a, 0x3d}}
	var manager *windowsActivationManager
	hr, _, _ = ole.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&clsid)), 0, 4, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&manager))) // CLSCTX_LOCAL_SERVER
	if int32(uint32(hr)) < 0 || manager == nil || manager.VTable == nil {
		return 0, errors.New("OFFICIAL_APPMODEL_MANAGER_UNAVAILABLE")
	}
	defer syscall.SyscallN(manager.VTable.Release, uintptr(unsafe.Pointer(manager)))
	if ctx.Err() != nil {
		return 0, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	var pid uint32
	hr, _, _ = syscall.SyscallN(manager.VTable.ActivateApplication, uintptr(unsafe.Pointer(manager)), uintptr(unsafe.Pointer(id)), 0, 0, uintptr(unsafe.Pointer(&pid))) // AO_NONE, no arguments
	runtime.KeepAlive(id)
	runtime.KeepAlive(manager)
	if int32(uint32(hr)) < 0 {
		return 0, errors.New("OFFICIAL_APPMODEL_ACTIVATION_FAILED")
	}
	if ctx.Err() != nil {
		return 0, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	return pid, nil
}

func windowsProcessString(proc *syscall.LazyProc, handle uintptr, noIdentity uint32) (string, error) {
	if proc.Find() != nil {
		return "", errors.New("OFFICIAL_PROCESS_IDENTITY_API_UNAVAILABLE")
	}
	var length uint32
	code, _, _ := proc.Call(handle, uintptr(unsafe.Pointer(&length)), 0)
	if uint32(code) == noIdentity {
		return "", nil
	}
	if code != 122 || length < 2 || length > 32768 {
		return "", errors.New("OFFICIAL_PROCESS_IDENTITY_READ_FAILED")
	}
	buffer := make([]uint16, length)
	code, _, _ = proc.Call(handle, uintptr(unsafe.Pointer(&length)), uintptr(unsafe.Pointer(&buffer[0])))
	if code != 0 || length < 2 || length > uint32(len(buffer)) || buffer[length-1] != 0 {
		return "", errors.New("OFFICIAL_PROCESS_IDENTITY_READ_FAILED")
	}
	return syscall.UTF16ToString(buffer[:length]), nil
}

func readWindowsProcessIdentity(ctx context.Context, pid uint32) (windowsProcessIdentity, error) {
	r := windowsProcessIdentity{PID: pid, ProcessArchitecture: "UNKNOWN", NativeArchitecture: "UNKNOWN", Translation: "UNKNOWN"}
	if pid == 0 || ctx.Err() != nil {
		return r, errors.New("OFFICIAL_PROCESS_READ_CANCELLED_OR_INVALID")
	}
	kernel := syscall.NewLazyDLL("kernel32.dll")
	handle, _, _ := kernel.NewProc("OpenProcess").Call(0x00101000, 0, uintptr(pid)) // limited query + synchronize; never VM read/write
	if handle == 0 {
		return r, errors.New("OFFICIAL_PROCESS_HANDLE_UNAVAILABLE")
	}
	defer kernel.NewProc("CloseHandle").Call(handle)
	if state, _, _ := kernel.NewProc("WaitForSingleObject").Call(handle, 0); state != 258 {
		return r, errors.New("OFFICIAL_ACTIVATED_PROCESS_NOT_RUNNING")
	}
	image := make([]uint16, 32768)
	length := uint32(len(image))
	ok, _, _ := kernel.NewProc("QueryFullProcessImageNameW").Call(handle, 0, uintptr(unsafe.Pointer(&image[0])), uintptr(unsafe.Pointer(&length)))
	if ok == 0 || length == 0 || length >= uint32(len(image)) {
		return r, errors.New("OFFICIAL_PROCESS_IMAGE_READ_FAILED")
	}
	r.ImagePath = syscall.UTF16ToString(image[:length])
	arch := kernel.NewProc("IsWow64Process2")
	if arch.Find() != nil {
		return r, errors.New("OFFICIAL_PROCESS_ARCHITECTURE_API_UNAVAILABLE")
	}
	var processMachine, nativeMachine uint16
	ok, _, _ = arch.Call(handle, uintptr(unsafe.Pointer(&processMachine)), uintptr(unsafe.Pointer(&nativeMachine)))
	if ok == 0 {
		return r, errors.New("OFFICIAL_PROCESS_ARCHITECTURE_READ_FAILED")
	}
	native, process, translation, status := coherenceWindowsArchitecture(processMachine, nativeMachine)
	if status != "OBSERVED" {
		return r, errors.New("OFFICIAL_PROCESS_ARCHITECTURE_UNSUPPORTED")
	}
	r.NativeArchitecture, r.ProcessArchitecture, r.Translation = native, process, translation
	var err error
	r.PackageFullName, err = windowsProcessString(kernel.NewProc("GetPackageFullName"), handle, 15700)
	if err != nil {
		return r, err
	}
	r.ApplicationID, err = windowsProcessString(kernel.NewProc("GetApplicationUserModelId"), handle, 15703)
	if err != nil {
		return r, err
	}
	if ctx.Err() != nil {
		return r, errors.New("OFFICIAL_ACTIVATION_CANCELLED")
	}
	if state, _, _ := kernel.NewProc("WaitForSingleObject").Call(handle, 0); state != 258 {
		return r, errors.New("OFFICIAL_ACTIVATED_PROCESS_NOT_RUNNING")
	}
	r.Running = true
	return r, nil
}
