#!/usr/bin/env python3
"""Fresh GitHub Mac CI only: signed official app GUI Stage1, never local use."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import selectors
import stat
import subprocess
import sys
import time
import zipfile

PROJECT = Path(__file__).resolve().parents[1]
PINNED_ARCHIVE_SHA256 = "800806556cacece6bdacbb9f3aef1849a9ed8d6fc2ee0eb2ed881a098d094eab"
PINNED_VERSION = "7.37095.0"
SCHEMA = "hongai.official-devtools-gui-probe.v1"
BOOLEAN_KEYS = {
    "settingsWritten", "devToolsOpened", "targetIdentified", "metadataReadbackAccepted",
    "overrideRequested", "readbackChanged", "restored", "cleanupVerified", "rootTerminationObserved",
    "keyboardEventsSent", "promptRequested", "tccModified", "clipboardReadOrWritten", "pageBodyOrNetworkRead",
    "nativeHardwareReadsCovered", "helperAndMcpReadsCovered", "accountBusinessTested", "fullEnvironmentAccepted",
    "firstLaunchReadsCovered", "officialCodeModified", "permissionsCheckedHere", "accessibilityTrusted",
    "postEventAccess", "screenCaptureAccess", "consolePromptIdentified", "consoleOutputContainerIdentified",
    "consoleFocusVerified", "freshMarkersVerified", "sameDevToolsWindowObserved",
}
ALWAYS_FALSE = {
    "overrideRequested", "readbackChanged", "restored", "promptRequested", "tccModified",
    "clipboardReadOrWritten", "pageBodyOrNetworkRead", "nativeHardwareReadsCovered", "helperAndMcpReadsCovered",
    "accountBusinessTested", "fullEnvironmentAccepted", "firstLaunchReadsCovered", "officialCodeModified",
}
TEXT_KEYS = {"schema", "source", "status", "phase", "code", "permissionsScope", "runID", "originCategory",
             "initialTimeZone", "confirmationTimeZone", "shortcutCandidate"}
UI_BOOLEAN_KEYS = {
    "activationRequestAccepted", "applicationActive", "applicationHidden", "applicationFinishedLaunching",
    "focusedWindowOwned", "uniqueMainWindowFocused", "newOwnedWindowObserved", "menuBarObserved",
    "developerTopMenuObserved", "viewTopMenuObserved", "devToolsMenuItemObserved", "devToolsMenuActionInvoked",
    "initialMainWindowVerified", "initialActivationVerified",
    "devToolsStructureVerified", "consoleTabActionInvoked", "consoleTabSelected",
    "manualAccessibilitySettable", "manualAccessibilityEnableRequested", "manualAccessibilityRestoreRequested",
    "manualAccessibilityRestoreReadbackMatches",
}
UI_COUNT_KEYS = {
    "axWindowCount", "ownedWindowServerCount", "ownedOnscreenNormalWindowCount", "ownedAXWindowCount",
    "ownedStandardWindowCount", "unverifiedWindowOwnerCount", "devToolsTitleClassCount", "missingTitleCount",
    "otherTitleCount", "newDevToolsCandidateCount", "enabledDevToolsMenuItemCount",
    "newOwnedWindowCount", "panelsTabGroupCount", "panelsConsoleTabCount", "panelsCompanionTabCount",
    "devToolsCustomizeButtonCount", "consolePromptCount", "consoleOutputStructureCount",
    "processSnapshotBasicCount", "processSnapshotPreciseCandidateCount",
}
UI_AX_STATUSES = {"OBSERVED", "NO_VALUE", "UNSUPPORTED", "API_DISABLED", "CANNOT_COMPLETE", "OTHER_AX_ERROR", "EMPTY", "LIMIT"}
UI_ENUMS = {
    "activationPolicy": {"REGULAR", "ACCESSORY", "PROHIBITED", "UNKNOWN"},
    "axWindowStatus": UI_AX_STATUSES,
    "windowServerStatus": {"OBSERVED", "UNAVAILABLE", "LIMIT", "NOT_OBSERVED_WITHOUT_CAPTURE_PERMISSION"},
    "devToolsMenuActionStatus": UI_AX_STATUSES,
    "consoleTabActionStatus": UI_AX_STATUSES,
    "devToolsStructureMode": {"NOT_IDENTIFIED", "DIRECT_CONSOLE_STRUCTURE", "PANELS_CONTROLS_STRUCTURE"},
    "processSnapshotMode": {"FULL_BUNDLE_PREFILTER", "OWNED_SUBTREE"},
    "manualAccessibilitySettableStatus": UI_AX_STATUSES,
    "manualAccessibilityOriginalReadStatus": UI_AX_STATUSES | {"TYPE_NOT_BOOLEAN"},
    "manualAccessibilityReadbackStatus": UI_AX_STATUSES | {"TYPE_NOT_BOOLEAN"},
    "manualAccessibilityRestoreReadbackStatus": UI_AX_STATUSES | {"TYPE_NOT_BOOLEAN"},
    "manualAccessibilityOriginalValue": {"TRUE", "FALSE", "UNKNOWN"},
    "manualAccessibilityReadbackValue": {"TRUE", "FALSE", "UNKNOWN"},
    "manualAccessibilityRestoreReadbackValue": {"TRUE", "FALSE", "UNKNOWN"},
    "manualAccessibilityEnableStatus": UI_AX_STATUSES | {"ALREADY_TRUE_NOT_CHANGED"},
    "manualAccessibilityRestoreStatus": UI_AX_STATUSES | {"NOT_CHANGED", "SKIPPED_ORIGINAL_UNKNOWN",
                                                          "OWNED_PROCESS_EXITED_NO_STATE", "OWNER_IDENTITY_CHANGED"},
}


class ProbeError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def fail(code):
    raise ProbeError(code)


def require_ci(environment, platform):
    if (platform != "darwin" or environment.get("GITHUB_ACTIONS") != "true" or
            environment.get("RUNNER_OS") != "macOS" or environment.get("RUNNER_ARCH") not in ("ARM64", "arm64") or
            environment.get("RUNNER_ENVIRONMENT") != "github-hosted" or not environment.get("RUNNER_TEMP")):
        fail("FRESH_GITHUB_HOSTED_MAC_ARM64_CI_REQUIRED")


def load_capability(project=PROJECT):
    project = project.resolve()
    for directory in ("native-capability-audit", "environment-capabilities"):
        path = project / directory / "audit_macos_app.py"
        if not path.is_file() or path.is_symlink() or path.resolve(strict=True) != path:
            continue
        spec = importlib.util.spec_from_file_location("_hongai_gui_capability", path)
        if spec is None or spec.loader is None:
            fail("TRUSTED_STATIC_CAPABILITY_MODULE_UNAVAILABLE")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    fail("TRUSTED_STATIC_CAPABILITY_MODULE_UNAVAILABLE")


def fresh_candidates(home):
    return (home / "Library/Application Support/Claude", home / "Library/Application Support/Claude-Data",
            home / "Library/Containers/com.anthropic.claudefordesktop")


def require_fresh_profiles(home):
    if any(path.exists() or path.is_symlink() for path in fresh_candidates(home)):
        fail("EXISTING_DEFAULT_PROFILE_REFUSES_GUI_PROBE")


def new_session(raw, runner_temp):
    path = Path(raw)
    if not path.is_absolute() or path.exists() or path.is_symlink():
        fail("NEW_ABSOLUTE_CI_SESSION_REQUIRED")
    try:
        approved = Path(runner_temp).resolve(strict=True)
        parent = path.parent.resolve(strict=True)
        parent.relative_to(approved)
    except Exception:
        fail("SESSION_OUTSIDE_APPROVED_RUNNER_TEMP")
    target = parent / path.name
    target.mkdir(mode=0o700)
    (target / "temp").mkdir(mode=0o700)
    return target


def write_fresh_settings(home):
    require_fresh_profiles(home)
    parent = home / "Library/Application Support"
    if not parent.is_dir() or parent.is_symlink() or parent.resolve(strict=True) != parent:
        fail("DEFAULT_SETTINGS_PARENT_NOT_REAL_DIRECTORY")
    profile = parent / "Claude"
    profile.mkdir(mode=0o700)  # Exclusive: no existing customer/default profile accepted.
    expected = profile.stat()
    data = b'{"allowDevTools":true}\n'
    descriptor = os.open(profile / "developer_settings.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if not os.path.samestat(expected, profile.lstat()) or profile.is_symlink():
        fail("NEW_DEVELOPER_SETTINGS_DIRECTORY_CHANGED")
    return profile


def stream_hash(stream, maximum, deadline):
    digest, count = hashlib.sha256(), 0
    while True:
        if time.monotonic() >= deadline:
            fail("OFFICIAL_SOURCE_HASH_TIME_LIMIT")
        block = stream.read(1024 * 1024)
        if not block:
            return digest.hexdigest(), count
        count += len(block)
        if count > maximum:
            fail("OFFICIAL_SOURCE_SIZE_LIMIT")
        digest.update(block)


def verify_source(raw_app, raw_archive, capability):
    app, archive = Path(raw_app), Path(raw_archive)
    if (not app.is_absolute() or app.suffix != ".app" or app.is_symlink() or not app.is_dir() or
            not archive.is_absolute() or archive.is_symlink() or not archive.is_file()):
        fail("ABSOLUTE_OFFICIAL_SOURCE_FILES_REQUIRED")
    app, archive = app.resolve(strict=True), archive.resolve(strict=True)
    archive_stat = archive.lstat()
    if not stat.S_ISREG(archive_stat.st_mode) or not 1 <= archive_stat.st_size <= 600 * 1024 * 1024:
        fail("PINNED_ARCHIVE_SIZE_INVALID")
    deadline = time.monotonic() + 90
    with capability._open_regular(archive, archive_stat) as stream:
        actual, _ = stream_hash(stream, 600 * 1024 * 1024, deadline)
    if actual != PINNED_ARCHIVE_SHA256:
        fail("OFFICIAL_ARCHIVE_SHA256_NOT_PINNED_R8")
    metadata, expected = capability._inside_file(app, "Contents/Info.plist", capability.PLIST_LIMIT)
    with capability._open_regular(metadata, expected) as stream:
        info = plistlib.loads(stream.read(capability.PLIST_LIMIT + 1))
    if (type(info) is not dict or info.get("CFBundleIdentifier") != capability.BUNDLE_ID or
            info.get("CFBundleShortVersionString") != PINNED_VERSION or info.get("CFBundleExecutable") != "Claude"):
        fail("PINNED_OFFICIAL_APP_IDENTITY_MISMATCH")
    executable, expected_exe = capability._inside_file(app, "Contents/MacOS/Claude", 512 * 1024 * 1024)
    with capability._open_regular(executable, expected_exe) as stream:
        main_hash, main_size = stream_hash(stream, 512 * 1024 * 1024, deadline)
    with capability._open_regular(archive, archive_stat) as stream, zipfile.ZipFile(stream) as package:
        entries = package.infolist()
        if len(entries) > 4096:
            fail("PINNED_ARCHIVE_ENTRY_LIMIT")
        matching = [entry for entry in entries if entry.filename == "Claude.app/Contents/MacOS/Claude"]
        if len(matching) != 1 or matching[0].file_size != main_size:
            fail("OFFICIAL_MAIN_EXECUTABLE_ARCHIVE_TIE_MISSING")
        with package.open(matching[0]) as member:
            zipped_hash, _ = stream_hash(member, 512 * 1024 * 1024, deadline)
        if zipped_hash != main_hash:
            fail("OFFICIAL_MAIN_EXECUTABLE_ARCHIVE_TIE_MISMATCH")
    if (not capability._same_file(archive_stat, archive.lstat()) or
            not capability._same_file(expected, metadata.lstat()) or
            not capability._same_file(expected_exe, executable.lstat())):
        fail("PINNED_OFFICIAL_SOURCE_CHANGED_DURING_VERIFICATION")
    code, _, _ = capability._run_bounded((capability.TOOL, "--verify", "--deep", "--strict", "-R=" + capability.REQUIREMENT, str(app)), 30)
    if code != 0:
        fail("OFFICIAL_APPLICATION_SIGNATURE_NOT_VERIFIED")
    return app, executable


def parse_report(data, run_id):
    if type(data) is not bytes or len(data) > 8192:
        fail("NATIVE_GUI_REPORT_LIMIT")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                fail("NATIVE_GUI_REPORT_DUPLICATE_FIELD")
            result[key] = value
        return result
    try:
        report = json.loads(data, object_pairs_hook=pairs)
    except ProbeError:
        raise
    except Exception:
        fail("NATIVE_GUI_REPORT_INVALID_JSON")
    if type(report) is not dict or set(report) - BOOLEAN_KEYS - TEXT_KEYS - {"uiDiagnostics"}:
        fail("NATIVE_GUI_REPORT_UNKNOWN_FIELD")
    if (report.get("schema") != SCHEMA or report.get("source") != "PUBLIC_BUILTIN_DEVTOOLS_GUI" or
            report.get("permissionsScope") != "CURRENT_GUI_BROKER_ONLY" or report.get("runID") != run_id):
        fail("NATIVE_GUI_REPORT_IDENTITY_MISMATCH")
    for key in BOOLEAN_KEYS & report.keys():
        if type(report[key]) is not bool:
            fail("NATIVE_GUI_REPORT_BOOLEAN_INVALID")
    for key in ALWAYS_FALSE:
        if report.get(key) is not False:
            fail("NATIVE_GUI_REPORT_SCOPE_OVERCLAIM")
    for key in ("phase", "code", "status"):
        if not isinstance(report.get(key), str) or not re.fullmatch(r"[A-Z0-9_]{1,100}", report[key]):
            fail("NATIVE_GUI_REPORT_SYMBOLIC_CODE_INVALID")
    if report.get("shortcutCandidate") not in (None, "MCP_CURRENT_CMD_OPTION_I", "MCP_LEGACY_CMD_OPTION_SHIFT_I"):
        fail("NATIVE_GUI_SHORTCUT_NOT_DOCUMENTED_ENUM")
    ui = report.get("uiDiagnostics", {})
    validate_ui_diagnostics(ui)
    if report["status"] == "READ_ONLY_RENDERER_METADATA_OBSERVED":
        for key in ("devToolsOpened", "targetIdentified", "metadataReadbackAccepted", "cleanupVerified",
                    "permissionsCheckedHere", "accessibilityTrusted", "postEventAccess", "consolePromptIdentified",
                    "consoleOutputContainerIdentified", "consoleFocusVerified", "freshMarkersVerified", "sameDevToolsWindowObserved"):
            if report.get(key) is not True:
                fail("NATIVE_GUI_READBACK_EVIDENCE_INCOMPLETE")
        if report.get("originCategory") != "CLAUDE_HTTPS":
            fail("NATIVE_GUI_ORIGIN_NOT_ALLOWLISTED")
        if ui.get("initialMainWindowVerified") is not True or ui.get("initialActivationVerified") is not True:
            fail("NATIVE_GUI_INITIAL_WINDOW_EVIDENCE_INCOMPLETE")
        validate_structure_evidence(ui)
        validate_manual_accessibility_evidence(ui)
        zone = report.get("initialTimeZone")
        if not isinstance(zone, str) or not re.fullmatch(r"[A-Za-z0-9_+/-]{1,96}", zone) or report.get("confirmationTimeZone") != zone:
            fail("NATIVE_GUI_TIMEZONE_CONFIRMATION_INVALID")
    elif report["status"] != "NOT_ACCEPTED":
        fail("NATIVE_GUI_STATUS_NOT_ALLOWED")
    return report


def validate_ui_diagnostics(value):
    if type(value) is not dict or set(value) - UI_BOOLEAN_KEYS - UI_COUNT_KEYS - UI_ENUMS.keys():
        fail("NATIVE_GUI_UI_DIAGNOSTIC_FIELD_NOT_ALLOWED")
    for key, item in value.items():
        if key in UI_BOOLEAN_KEYS and type(item) is not bool:
            fail("NATIVE_GUI_UI_DIAGNOSTIC_BOOLEAN_INVALID")
        if key in UI_COUNT_KEYS and item is not None and (type(item) is not int or not 0 <= item <= 4096):
            fail("NATIVE_GUI_UI_DIAGNOSTIC_COUNT_INVALID")
        if key in UI_ENUMS and (type(item) is not str or item not in UI_ENUMS[key]):
            fail("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID")


def validate_structure_evidence(value):
    """Validate fixed structural observations; no title/new-window-only acceptance."""
    validate_ui_diagnostics(value)
    if (value.get("newOwnedWindowCount") != 1 or value.get("newDevToolsCandidateCount") != 1 or
            value.get("devToolsStructureVerified") is not True or value.get("consolePromptCount") != 1 or
            value.get("consoleOutputStructureCount") != 1):
        fail("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE")
    mode = value.get("devToolsStructureMode")
    if mode == "DIRECT_CONSOLE_STRUCTURE":
        return
    if (mode != "PANELS_CONTROLS_STRUCTURE" or value.get("panelsTabGroupCount") != 1 or
            value.get("panelsConsoleTabCount") != 1 or value.get("panelsCompanionTabCount", 0) < 2 or
            value.get("devToolsCustomizeButtonCount") != 1 or value.get("consoleTabActionInvoked") is not True or
            value.get("consoleTabSelected") is not True):
        fail("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE")


def validate_manual_accessibility_evidence(value):
    """A supported request/readback trace never replaces actual renderer evidence."""
    validate_ui_diagnostics(value)
    if (value.get("manualAccessibilitySettableStatus") != "OBSERVED" or
            value.get("manualAccessibilitySettable") is not True or
            value.get("manualAccessibilityOriginalReadStatus") != "OBSERVED"):
        fail("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE")
    read_status = value.get("manualAccessibilityReadbackStatus")
    read_value = value.get("manualAccessibilityReadbackValue")
    if (read_status not in UI_AX_STATUSES | {"TYPE_NOT_BOOLEAN"} or
            read_value not in {"TRUE", "FALSE", "UNKNOWN"} or
            (read_status == "OBSERVED") != (read_value in {"TRUE", "FALSE"})):
        fail("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE")
    original = value.get("manualAccessibilityOriginalValue")
    if original == "TRUE":
        if (value.get("manualAccessibilityEnableRequested") is False and
                value.get("manualAccessibilityEnableStatus") == "ALREADY_TRUE_NOT_CHANGED" and
                value.get("manualAccessibilityRestoreRequested") is False and
                value.get("manualAccessibilityRestoreStatus") == "NOT_CHANGED"):
            return
    elif original == "FALSE":
        if (value.get("manualAccessibilityEnableRequested") is True and
                value.get("manualAccessibilityEnableStatus") == "OBSERVED" and
                value.get("manualAccessibilityRestoreRequested") is True and
                value.get("manualAccessibilityRestoreStatus") == "OBSERVED" and
                value.get("manualAccessibilityRestoreReadbackStatus") == "OBSERVED" and
                value.get("manualAccessibilityRestoreReadbackValue") == "FALSE" and
                value.get("manualAccessibilityRestoreReadbackMatches") is True):
            return
    fail("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE")


def parse_process_policy_fixtures(data):
    """Only validates our native synthetic selector-test receipt, never live evidence."""
    if type(data) is not bytes or len(data) > 1024:
        fail("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID")
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                fail("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID")
            value[key] = item
        return value
    try:
        value = json.loads(data, object_pairs_hook=pairs)
    except ProbeError:
        raise
    except Exception:
        fail("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID")
    expected = {"schema": "hongai.gui-process-policy-fixtures.v1", "source": "SYNTHETIC_FIXED_FIXTURE",
                "status": "PASS", "checks": 12, "code": "PROCESS_POLICY_FIXTURES_PASSED"}
    if type(value) is not dict or value != expected or type(value.get("checks")) is not int:
        fail("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID")
    return value


def compile_broker(session, home):
    source = Path(__file__).resolve().with_name("gui_probe.m")
    if not source.is_file() or source.is_symlink():
        fail("TRUSTED_GUI_PROBE_SOURCE_REQUIRED")
    binary = session / "gui-probe"
    environment = {**os.environ, "TMPDIR": str(session / "temp") + "/", "HOME": str(home)}
    for command in (("/usr/bin/clang", "-fobjc-arc", "-fno-modules", "-framework", "AppKit", "-framework", "ApplicationServices", "-framework", "CoreGraphics", "-lproc", str(source), "-o", str(binary)),
                    ("/usr/bin/codesign", "--sign", "-", "--timestamp=none", str(binary)),
                    ("/usr/bin/codesign", "--verify", "--strict", str(binary))):
        # Only our fixed compiler/signing commands run here. Their bounded
        # failure diagnostics concern our source, never the official app's
        # stderr, account, profile or network traffic.
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                cwd=session, env=environment, timeout=30, shell=False, check=False)
        if result.returncode != 0:
            sys.stderr.write("OWN_GUI_BROKER_BUILD_DIAGNOSTIC\n" + result.stderr[:16384].decode("utf-8", errors="replace") + "\n")
            fail("OWN_GUI_BROKER_BUILD_OR_SIGNATURE_FAILED")
    return binary


def read_bounded_report(stream):
    deadline, output = time.monotonic() + 2, bytearray()
    os.set_blocking(stream.fileno(), False)
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                fail("NATIVE_GUI_REPORT_PIPE_NOT_CLOSED")
            for key, _ in selector.select(min(0.1, remaining)):
                try:
                    data = os.read(key.fd, 2048)
                except BlockingIOError:
                    continue
                if not data:
                    selector.unregister(key.fileobj)
                elif len(output) + len(data) > 8192:
                    fail("NATIVE_GUI_REPORT_LIMIT")
                else:
                    output.extend(data)
    return bytes(output)


def run(app_path, archive_path, session_path):
    require_ci(os.environ, sys.platform)
    capability = load_capability()
    home = Path.home().resolve(strict=True)
    require_fresh_profiles(home)
    app, executable = verify_source(app_path, archive_path, capability)
    session = new_session(session_path, os.environ["RUNNER_TEMP"])
    binary = compile_broker(session, home)
    profile = write_fresh_settings(home)
    if {entry.name for entry in profile.iterdir()} != {"developer_settings.json"}:
        fail("UNEXPECTED_DEFAULT_PROFILE_STATE_BEFORE_LAUNCH")
    run_id, one, two = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16)
    process = subprocess.Popen((str(binary), str(app), str(executable), run_id, one, two),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               cwd=session, env={**os.environ, "TMPDIR": str(session / "temp") + "/"}, shell=False)
    try:
        # Keep the private control pipe open during the finite automatic probe.
        # communicate() would close stdin immediately and falsely cancel it.
        deadline = time.monotonic() + 165
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        if process.poll() is None:
            try:
                process.stdin.write(b"stop\n")
                process.stdin.flush()
            except (BrokenPipeError, OSError):
                # Preserve the already-produced native failure when the child
                # exits between poll() and the stop request.
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
                fail("GUI_BROKER_CLEANUP_NOT_CONFIRMED_WITHIN_BOUND")
        data = read_bounded_report(process.stdout)
        report = parse_report(data, run_id)
        report["settingsWritten"] = True
        report["signatureVerified"] = True
        report["officialArchiveSha256"] = PINNED_ARCHIVE_SHA256
        report["sourceMainExecutableTiedToArchive"] = True
        report["stage"] = "STAGE1_READ_ONLY_NO_OVERRIDE"
        if process.returncode != 0 and report["status"] == "READ_ONLY_RENDERER_METADATA_OBSERVED":
            fail("GUI_BROKER_EXIT_STATUS_CONFLICT")
        return report
    finally:
        process.stdin.close()
        process.stdout.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fresh disposable Mac CI GUI readback only")
    parser.add_argument("--app", required=True)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--session", required=True)
    arguments = parser.parse_args(argv)
    try:
        report = run(arguments.app, arguments.archive, arguments.session)
    except ProbeError as error:
        report = {"schema": SCHEMA, "source": "PUBLIC_BUILTIN_DEVTOOLS_GUI", "status": "NOT_ACCEPTED",
                  "phase": "PREPARATION_OR_PROTOCOL", "code": error.code, "fullEnvironmentAccepted": False,
                  "nativeHardwareReadsCovered": False, "helperAndMcpReadsCovered": False, "accountBusinessTested": False,
                  "overrideRequested": False, "readbackChanged": False, "restored": False, "cleanupVerified": False}
    except Exception:
        report = {"schema": SCHEMA, "status": "NOT_ACCEPTED", "code": "FRESH_CI_GUI_PROBE_UNAVAILABLE",
                  "fullEnvironmentAccepted": False, "cleanupVerified": False}
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["status"] == "READ_ONLY_RENDERER_METADATA_OBSERVED" else 2


if __name__ == "__main__":
    sys.exit(main())
