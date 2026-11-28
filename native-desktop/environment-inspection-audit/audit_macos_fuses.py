#!/usr/bin/env python3
"""Static, read-only signed-official-app Electron fuse audit. Never launches it."""
from __future__ import annotations

from collections import deque
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import stat
import sys
import time

from electron_fuses import FuseAuditError, MAX_FRAMEWORK_BYTES, check_deadline, fail, inspect_file

SCHEMA = "hongai.electron-fuse-audit.v1"
PROJECT = Path(__file__).resolve().parents[1]
AUDIT_SECONDS = 180
CANDIDATES = (
    "Contents/Frameworks/Electron Framework.framework/Electron Framework",
    "Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework",
    "Contents/Frameworks/Electron Framework.framework/Versions/Current/Electron Framework",
)


def load_capability(project=PROJECT):
    project = project.resolve()
    for directory in ("native-capability-audit", "environment-capabilities"):
        source = project / directory / "audit_macos_app.py"
        try:
            if not source.is_file() or source.is_symlink() or source.resolve(strict=True) != source:
                continue
            source.resolve(strict=True).relative_to(project)
            spec = importlib.util.spec_from_file_location("_hongai_fuse_static_capability", source)
            if spec is None or spec.loader is None:
                return None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        except Exception:
            return None
    return None


CAPABILITY = load_capability()


def canonical_candidate(bundle, relative):
    # Framework aliases are expected, but every traversed link must remain
    # inside this approved bundle. No recursive discovery or external targets.
    pending, parts, links = deque(Path(relative).parts), [], 0
    while pending:
        component = pending.popleft()
        if component in ("", "."):
            continue
        if component == "..":
            if not parts:
                fail("FRAMEWORK_LINK_ESCAPES_BUNDLE")
            parts.pop()
            continue
        path = bundle.joinpath(*parts, component)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if links > 16 or info.st_size > 2048:
                fail("FRAMEWORK_LINK_LIMIT")
            target = os.readlink(path)
            if (not target or len(target.encode("utf-8")) > 2048 or Path(target).is_absolute() or
                    any(ord(value) < 32 or ord(value) == 127 for value in target)):
                fail("FRAMEWORK_LINK_TARGET_NOT_ALLOWED")
            pending.extendleft(reversed(Path(target).parts))
        else:
            if pending and not stat.S_ISDIR(info.st_mode):
                fail("FRAMEWORK_COMPONENT_NOT_DIRECTORY")
            parts.append(component)
    target = bundle.joinpath(*parts)
    try:
        target.resolve(strict=True).relative_to(bundle)
        info = target.lstat()
    except (OSError, ValueError, RuntimeError):
        fail("FRAMEWORK_PATH_NOT_APPROVED")
    if not stat.S_ISREG(info.st_mode) or not 32 <= info.st_size <= MAX_FRAMEWORK_BYTES:
        fail("FRAMEWORK_SIZE_OR_TYPE_NOT_ALLOWED")
    return target, info


def select_framework(bundle):
    unique = {}
    for relative in CANDIDATES:
        found = canonical_candidate(bundle, relative)
        if found is not None:
            path, info = found
            unique[(info.st_dev, info.st_ino)] = (path, info)
    if not unique:
        fail("KNOWN_ELECTRON_FRAMEWORK_NOT_FOUND")
    if len(unique) != 1:
        fail("MULTIPLE_DISTINCT_ELECTRON_FRAMEWORKS")
    return next(iter(unique.values()))


def safe_failure(code, synthetic=False):
    return {"schema": SCHEMA, "source": "SYNTHETIC_FIXED_FIXTURE" if synthetic else "STATIC_SIGNED_OFFICIAL_APP",
            "status": "NOT_OBSERVED", "code": code, "signatureVerified": False,
            "officialClientLaunched": False, "officialCodeModified": False,
            "profileOrAccountRead": False, "activeNetworkProbes": False,
            "runtimeInspectorVerified": False, "vendorMetadataProviderEstablished": False,
            "nativeHardwareReadsCovered": False, "helperEntitlementsCovered": False,
            "notarizationChecked": False,
            "customerReady": False}


def audit_app(raw, *, runner=None, _test_platform=None):
    synthetic = runner is not None
    capability = CAPABILITY
    if capability is None:
        fail("STATIC_CAPABILITY_MODULE_UNAVAILABLE")
    if (_test_platform if synthetic else sys.platform) != "darwin":
        fail("NATIVE_MACOS_HOST_REQUIRED")
    deadline = time.monotonic() + AUDIT_SECONDS
    try:
        if type(raw) is not str or not raw or len(raw) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in raw):
            fail("ABSOLUTE_OFFICIAL_APP_REQUIRED")
        original = Path(raw)
        if not original.is_absolute() or original.suffix != ".app" or not stat.S_ISDIR(original.lstat().st_mode):
            fail("ABSOLUTE_REAL_OFFICIAL_APP_REQUIRED")
        bundle = original.resolve(strict=True)
        bundle_stat = bundle.stat()
        info_path, info_stat = capability._inside_file(bundle, "Contents/Info.plist", capability.PLIST_LIMIT)
        with capability._open_regular(info_path, info_stat) as stream:
            info = plistlib.loads(stream.read(capability.PLIST_LIMIT + 1))
        if type(info) is not dict or info.get("CFBundleIdentifier") != capability.BUNDLE_ID:
            fail("OFFICIAL_APP_BUNDLE_ID_REQUIRED")
        framework, framework_stat = select_framework(bundle)
        # Reuse the existing strict real-file and Mach-O decoder. Canonical
        # framework aliases have already been bounded and constrained in-bundle.
        framework, framework_stat = capability._inside_file(bundle, str(framework.relative_to(bundle)), MAX_FRAMEWORK_BYTES)

        def command(arguments):
            check_deadline(deadline)
            response = (runner or capability._run_bounded)(tuple(arguments), min(30, deadline - time.monotonic()))
            if (type(response) is not tuple or len(response) != 3 or type(response[0]) is not int or
                    type(response[1]) is not bytes or type(response[2]) is not bytes or
                    len(response[1]) + len(response[2]) > capability.COMMAND_OUTPUT_LIMIT):
                fail("SIGNATURE_COMMAND_RESPONSE_INVALID")
            return response[0]

        if command((capability.TOOL, "--verify", "--deep", "--strict", "-R=" + capability.REQUIREMENT, str(bundle))) != 0:
            fail("OFFICIAL_APP_SIGNATURE_NOT_VERIFIED")
        framework_requirement = 'anchor apple generic and certificate leaf[subject.OU] = "' + capability.TEAM_ID + '"'
        verify_framework = (capability.TOOL, "--verify", "--strict", "-R=" + framework_requirement, str(framework))
        if command(verify_framework) != 0:
            fail("OFFICIAL_FRAMEWORK_SIGNATURE_NOT_VERIFIED")
        names = capability.inspect_architectures(framework, framework_stat)
        with capability._open_regular(framework, framework_stat) as stream:
            result = inspect_file(stream, framework_stat.st_size, capability, deadline)
            if not capability._same_file(framework_stat, os.fstat(stream.fileno())):
                fail("OFFICIAL_FRAMEWORK_CHANGED_DURING_AUDIT")
        if sorted(row["architecture"] for row in result["slices"]) != names:
            fail("FRAMEWORK_ARCHITECTURE_CHANGED")
        if command(verify_framework) != 0:
            fail("OFFICIAL_FRAMEWORK_SIGNATURE_CHANGED")
        if (original.resolve(strict=True) != bundle or
                (bundle.stat().st_dev, bundle.stat().st_ino) != (bundle_stat.st_dev, bundle_stat.st_ino) or
                not capability._same_file(info_stat, info_path.lstat()) or
                not capability._same_file(framework_stat, framework.lstat()) or
                select_framework(bundle)[0] != framework):
            fail("OFFICIAL_APP_CHANGED_DURING_AUDIT")
        return {**safe_failure("STATIC_FRAMEWORK_FUSE_OBSERVATION", synthetic), **result,
                "signatureVerified": True, "scope": "ELECTRON_FRAMEWORK_RECOGNIZED_MACHO_SLICES_STATIC_ONLY",
                "frameworkSignatureVerified": True,
                "runtimeInterpretation": "STATIC_FUSES_DO_NOT_PROVE_INSPECTOR_OR_VENDOR_PROVIDER"}
    except FuseAuditError:
        raise
    except capability.AuditError as error:
        fail(error.code)
    except Exception:
        fail("MAC_STATIC_FUSE_AUDIT_UNAVAILABLE")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) != 1:
            fail("USAGE_ONE_ABSOLUTE_OFFICIAL_APP_REQUIRED")
        report = audit_app(args[0])
    except FuseAuditError as error:
        report = safe_failure(error.code)
    print(json.dumps(report, separators=(",", ":"), ensure_ascii=True))
    return 0 if report["status"] == "OBSERVED" else 2


if __name__ == "__main__":
    sys.exit(main())
