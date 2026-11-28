//go:build windows

package main

import (
	"context"
	"errors"
	"time"
)

// Called only after the common adapter validates the exact sibling path,
// original directory identity and DataRoot owner. Existing ACLs are read-only.
func environmentCapacityControlPrivacy(path string, establish bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	script := `$p=$env:HONGAI_CAPACITY_CONTROL;$item=Get-Item -LiteralPath $p -Force;if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){exit 2};$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;$system=New-Object Security.Principal.SecurityIdentifier('S-1-5-18');$acl=Get-Acl -LiteralPath $p;$owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]);if($owner.Value -cnotin @($sid.Value,'S-1-5-18','S-1-5-32-544')){exit 3};if($env:HONGAI_CAPACITY_ESTABLISH -ceq 'yes'){$private=New-Object Security.AccessControl.DirectorySecurity;$private.SetAccessRuleProtection($true,$false);foreach($id in @($sid,$system)){$rule=New-Object Security.AccessControl.FileSystemAccessRule($id,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$private.AddAccessRule($rule)};(Get-Item -LiteralPath $p -Force).SetAccessControl($private)};$check=Get-Acl -LiteralPath $p;$rules=@($check.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if(-not $check.AreAccessRulesProtected -or $rules.Count -ne 2){exit 4};foreach($r in $rules){if($r.IdentityReference.Value -cnotin @($sid.Value,'S-1-5-18') -or $r.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or $r.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or $r.IsInherited -or $r.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit) -or $r.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){exit 5}};exit 0`
	mode := "no"
	if establish {
		mode = "yes"
	}
	if err := windowsEnvironmentCommand(ctx, script, map[string]string{
		"HONGAI_CAPACITY_CONTROL": path, "HONGAI_CAPACITY_ESTABLISH": mode,
	}).Run(); err != nil {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_PRIVATE_ACL_NOT_VERIFIED")
	}
	return nil
}
