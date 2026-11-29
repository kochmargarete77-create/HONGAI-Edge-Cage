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
             "initialTimeZone", "confirmationTimeZone", "shortcutCandidate", "pageBodyOrNetworkReadScope"}
UI_BOOLEAN_KEYS = {
    "activationRequestAccepted", "applicationActive", "applicationHidden", "applicationFinishedLaunching",
    "focusedWindowOwned", "uniqueMainWindowFocused", "newOwnedWindowObserved", "menuBarObserved",
    "developerTopMenuObserved", "viewTopMenuObserved", "devToolsMenuItemObserved", "devToolsMenuActionInvoked",
    "initialMainWindowVerified", "initialActivationVerified",
    "devToolsStructureVerified", "consoleTabActionInvoked", "consoleTabSelected",
    "manualAccessibilitySettable", "manualAccessibilityEnableRequested", "manualAccessibilityRestoreRequested",
    "manualAccessibilityRestoreReadbackMatches",
    "publicDevToolsTitleCandidate", "publicConsoleSelectionRequested", "axTraversalDepthBoundObserved",
    "publicConsoleSelectionSelected",
    "consolePromptDOMScopeComplete", "consolePromptAncestryVerified", "consolePromptValueSettable",
}
UI_COUNT_KEYS = {
    "axWindowCount", "ownedWindowServerCount", "ownedOnscreenNormalWindowCount", "ownedAXWindowCount",
    "ownedStandardWindowCount", "unverifiedWindowOwnerCount", "devToolsTitleClassCount", "missingTitleCount",
    "otherTitleCount", "newDevToolsCandidateCount", "enabledDevToolsMenuItemCount",
    "newOwnedWindowCount", "panelsTabGroupCount", "panelsConsoleTabCount", "panelsCompanionTabCount",
    "devToolsCustomizeButtonCount", "consolePromptCount", "consoleOutputStructureCount",
    "processSnapshotBasicCount", "processSnapshotPreciseCandidateCount",
    "consoleOutputDOMIdentifierReadableCount", "consoleOutputNativeIdentifierReadableCount", "knownAXNodeCount",
    "knownAXWebAreaCount", "knownAXTabGroupCount", "knownAXTabCount", "knownAXTextEntryCount", "knownConsoleLabelCount",
    "knownDOMIdentifierReadableCount", "knownNativeIdentifierReadableCount", "knownConsoleMessagesDOMCount", "knownConsolePromptDOMCount",
    "publicConsoleMatchingGroupCount", "publicConsoleMatchingTabCount", "axTraversalMaximumDepth", "axTraversalMaximumNodes",
    "consolePromptDOMAnchorCount", "consolePromptInputRoleCount", "consolePromptEnabledInputCount", "consolePromptScopeNodeCount",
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
    "publicConsoleSelectionAction": {"NOT_REQUESTED", "CHROME_CMD_OPTION_J", "AX_PRESS_MAIN_CONSOLE_TAB"},
    "publicConsoleSelectionStatus": {"NOT_STARTED", "NO_UNIQUE_MAIN_CONSOLE_TAB", "CONSOLE_TAB_DISABLED_OR_UNKNOWN", "AX_PRESS_ACCEPTED", "AX_PRESS_FAILED"},
    "consoleOutputIdentifierSource": {"NOT_OBSERVED", "AX_DOM_IDENTIFIER"},
    "consolePromptAnchorSource": {"NOT_OBSERVED", "AX_DOM_IDENTIFIER"},
    "consolePromptSelectionStatus": {"SEARCH_INCOMPLETE", "ANCHOR_NOT_OBSERVED", "ANCHOR_NOT_UNIQUE", "EDITOR_SCOPE_INCOMPLETE",
                                     "EDITOR_NOT_UNIQUE", "EDITOR_DISABLED_OR_UNKNOWN", "EDITOR_ANCESTRY_UNVERIFIED", "FOCUSABLE_INPUT_CANDIDATE"},
    "consolePromptValueSettableStatus": UI_AX_STATUSES,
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
THUMBNAIL_BOOLEAN_KEYS = {"permissionCheckedHere", "screenCaptureAccess", "captureRequested", "windowMappingVerified",
                          "identityReverifiedBeforeWrite", "fullFramePersisted", "otherWindowsCaptured", "accountOrProfileRead", "changesStage1Acceptance"}
THUMBNAIL_CODES = {"NOT_STARTED", "FRESH_GITHUB_CI_REQUIRED", "SCREEN_CAPTURE_PERMISSION_NOT_PRESENT", "DIAGNOSTIC_TIME_BUDGET_INVALID",
                   "PRIVATE_NEW_OUTPUT_DIRECTORY_REQUIRED", "PRIVATE_OUTPUT_DIRECTORY_CHANGED", "UNIQUE_OWNED_AX_WINDOW_NOT_VERIFIED",
                   "UNIQUE_CG_WINDOW_MAPPING_NOT_VERIFIED", "DIAGNOSTIC_TIMEOUT_OR_CANCELLED", "SINGLE_WINDOW_CAPTURE_METADATA_UNAVAILABLE",
                   "SINGLE_SC_WINDOW_IDENTITY_NOT_VERIFIED", "SINGLE_WINDOW_FRAME_NOT_OBSERVED", "CROPPED_PNG_BOUND_OR_ENCODING_FAILED",
                   "WINDOW_IDENTITY_CHANGED_BEFORE_PNG_WRITE", "EXCLUSIVE_PNG_WRITE_FAILED", "OWNED_TOP_STRIP_DIAGNOSTIC_WRITTEN",
                   "OWNED_WINDOW_DIAGNOSTIC_UNAVAILABLE", "DIAGNOSTIC_NOT_TRIGGERED"}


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
    if type(report) is not dict or set(report) - BOOLEAN_KEYS - TEXT_KEYS - {"uiDiagnostics", "windowThumbnailDiagnostic"}:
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
    if report.get("pageBodyOrNetworkReadScope") not in (None, "NO_PROGRAMMATIC_BODY_OR_NETWORK_PAYLOAD_EXTRACTION"):
        fail("NATIVE_GUI_EXTRACTION_SCOPE_INVALID")
    ui = report.get("uiDiagnostics", {})
    validate_ui_diagnostics(ui)
    if "windowThumbnailDiagnostic" in report:
        validate_thumbnail_diagnostic(report["windowThumbnailDiagnostic"])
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
            value.get("consoleOutputStructureCount") != 1 or value.get("consoleOutputIdentifierSource") != "AX_DOM_IDENTIFIER"):
        fail("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE")
    if (value.get("consolePromptAnchorSource") != "AX_DOM_IDENTIFIER" or value.get("consolePromptDOMAnchorCount") != 1 or
            value.get("consolePromptInputRoleCount") != 1 or value.get("consolePromptEnabledInputCount") != 1 or
            value.get("consolePromptDOMScopeComplete") is not True or value.get("consolePromptAncestryVerified") is not True or
            value.get("consolePromptSelectionStatus") != "FOCUSABLE_INPUT_CANDIDATE"):
        fail("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE")
    if value.get("publicConsoleSelectionRequested") is True:
        if value.get("publicDevToolsTitleCandidate") is not True:
            fail("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE")
        action = value.get("publicConsoleSelectionAction")
        if action == "AX_PRESS_MAIN_CONSOLE_TAB":
            if (value.get("publicConsoleMatchingGroupCount") != 1 or value.get("publicConsoleMatchingTabCount") != 1 or
                    value.get("publicConsoleSelectionStatus") != "AX_PRESS_ACCEPTED"):
                fail("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE")
        elif action != "CHROME_CMD_OPTION_J":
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


def parse_thumbnail_policy_fixtures(data):
    if type(data) is not bytes or len(data) > 1024:
        fail("NATIVE_THUMBNAIL_POLICY_FIXTURE_RECEIPT_INVALID")
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                fail("NATIVE_THUMBNAIL_POLICY_FIXTURE_RECEIPT_INVALID")
            value[key] = item
        return value
    try:
        value = json.loads(data, object_pairs_hook=pairs)
    except ProbeError:
        raise
    except Exception:
        fail("NATIVE_THUMBNAIL_POLICY_FIXTURE_RECEIPT_INVALID")
    expected = {"schema": "hongai.thumbnail-policy-fixtures.v1", "source": "SYNTHETIC_FIXED_FIXTURE",
                "status": "PASS", "checks": 8, "realWindowCaptured": False}
    if type(value) is not dict or value != expected or type(value.get("checks")) is not int or value.get("realWindowCaptured") is not False:
        fail("NATIVE_THUMBNAIL_POLICY_FIXTURE_RECEIPT_INVALID")
    return value


def parse_console_policy_fixtures(data):
    if type(data) is not bytes or len(data) > 1024:
        fail("NATIVE_CONSOLE_POLICY_FIXTURE_RECEIPT_INVALID")
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                fail("NATIVE_CONSOLE_POLICY_FIXTURE_RECEIPT_INVALID")
            value[key] = item
        return value
    try:
        value = json.loads(data, object_pairs_hook=pairs)
    except ProbeError:
        raise
    except Exception:
        fail("NATIVE_CONSOLE_POLICY_FIXTURE_RECEIPT_INVALID")
    expected = {"schema": "hongai.console-policy-fixtures.v1", "source": "SYNTHETIC_FIXED_FIXTURE",
                "status": "PASS", "checks": 18, "realConsoleOpened": False}
    if type(value) is not dict or value != expected or type(value.get("checks")) is not int or value.get("realConsoleOpened") is not False:
        fail("NATIVE_CONSOLE_POLICY_FIXTURE_RECEIPT_INVALID")
    return value


def validate_thumbnail_diagnostic(value):
    keys = THUMBNAIL_BOOLEAN_KEYS | {"schema", "status", "code", "scope", "contentScope", "pngWidth", "pngHeight", "pngBytes"}
    if type(value) is not dict or set(value) != keys:
        fail("WINDOW_THUMBNAIL_DIAGNOSTIC_FIELDS_INVALID")
    if (value["schema"] != "hongai.owned-window-thumbnail.v1" or value["scope"] != "FRESH_CI_OWNED_SINGLE_WINDOW_TOP_STRIP" or
            value["contentScope"] != "MAY_INCLUDE_FRESH_UNAUTHENTICATED_PAGE_OR_DOM_TEXT" or
            value["status"] not in {"NOT_CAPTURED", "CAPTURED_TOP_STRIP_ONLY"} or value["code"] not in THUMBNAIL_CODES):
        fail("WINDOW_THUMBNAIL_DIAGNOSTIC_SCOPE_INVALID")
    if any(type(value[key]) is not bool for key in THUMBNAIL_BOOLEAN_KEYS):
        fail("WINDOW_THUMBNAIL_DIAGNOSTIC_BOOLEAN_INVALID")
    if any(value[key] for key in ("fullFramePersisted", "otherWindowsCaptured", "accountOrProfileRead", "changesStage1Acceptance")):
        fail("WINDOW_THUMBNAIL_DIAGNOSTIC_SCOPE_OVERCLAIM")
    for key, maximum in (("pngWidth", 1024), ("pngHeight", 256), ("pngBytes", 512 * 1024)):
        if type(value[key]) is not int or not 0 <= value[key] <= maximum:
            fail("WINDOW_THUMBNAIL_DIAGNOSTIC_BOUND_INVALID")
    if value["status"] == "CAPTURED_TOP_STRIP_ONLY":
        if (value["code"] != "OWNED_TOP_STRIP_DIAGNOSTIC_WRITTEN" or any(value[key] is not True for key in
                ("permissionCheckedHere", "screenCaptureAccess", "captureRequested", "windowMappingVerified", "identityReverifiedBeforeWrite")) or
                min(value["pngWidth"], value["pngHeight"], value["pngBytes"]) < 1):
            fail("WINDOW_THUMBNAIL_DIAGNOSTIC_EVIDENCE_INCOMPLETE")
    elif value["code"] == "OWNED_TOP_STRIP_DIAGNOSTIC_WRITTEN" or any(value[key] for key in ("pngWidth", "pngHeight", "pngBytes")):
        fail("WINDOW_THUMBNAIL_DIAGNOSTIC_EVIDENCE_INCOMPLETE")


def validate_thumbnail_png_bytes(data, value):
    validate_thumbnail_diagnostic(value)
    if (type(data) is not bytes or value["status"] != "CAPTURED_TOP_STRIP_ONLY" or len(data) != value["pngBytes"] or
            not 33 <= len(data) <= 512 * 1024 or not data.startswith(b"\x89PNG\r\n\x1a\n") or
            data[8:12] != b"\x00\x00\x00\x0d" or data[12:16] != b"IHDR" or
            int.from_bytes(data[16:20], "big") != value["pngWidth"] or int.from_bytes(data[20:24], "big") != value["pngHeight"]):
        fail("WINDOW_THUMBNAIL_ARTIFACT_BYTES_INVALID")
    return hashlib.sha256(data).hexdigest()


def read_private_thumbnail_file(file, maximum):
    descriptor = os.open(file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or not 1 <= metadata.st_size <= maximum or metadata.st_uid != os.getuid() or
                stat.S_IMODE(metadata.st_mode) != 0o600):
            fail("WINDOW_THUMBNAIL_ARTIFACT_NOT_PRIVATE_REGULAR_FILE")
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        if (len(data) != metadata.st_size or not os.path.samestat(metadata, after) or metadata.st_size != after.st_size or
                metadata.st_mtime_ns != after.st_mtime_ns):
            fail("WINDOW_THUMBNAIL_ARTIFACT_BYTES_INVALID")
    return data


def write_private_new_file(file, data):
    descriptor = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


def save_thumbnail_receipt(directory, report):
    value = report.get("windowThumbnailDiagnostic")
    if value is None:
        value = {key: False for key in THUMBNAIL_BOOLEAN_KEYS}
        value.update(schema="hongai.owned-window-thumbnail.v1", status="NOT_CAPTURED", code="DIAGNOSTIC_NOT_TRIGGERED",
                     scope="FRESH_CI_OWNED_SINGLE_WINDOW_TOP_STRIP", contentScope="MAY_INCLUDE_FRESH_UNAUTHENTICATED_PAGE_OR_DOM_TEXT",
                     pngWidth=0, pngHeight=0, pngBytes=0)
    validate_thumbnail_diagnostic(value)
    digest = None
    if value["status"] == "CAPTURED_TOP_STRIP_ONLY":
        data = read_private_thumbnail_file(directory / "owned-window-thumbnail.png", 512 * 1024)
        digest = validate_thumbnail_png_bytes(data, value)
    receipt = {"schema": "hongai.window-thumbnail-artifact.v1", "stage1Status": report["status"], "stage1Code": report["code"],
               "diagnostic": value, "file": "owned-window-thumbnail.png" if digest else None, "pngSha256": digest}
    data = (json.dumps(receipt, separators=(",", ":")) + "\n").encode()
    if len(data) > 4096:
        fail("WINDOW_THUMBNAIL_RECEIPT_LIMIT")
    write_private_new_file(directory / "thumbnail-diagnostic.json", data)
    return receipt


def export_thumbnail_artifacts(directory, destination):
    """Copies only the validated fixed receipt and cropped PNG, never a directory tree."""
    raw = read_private_thumbnail_file(directory / "thumbnail-diagnostic.json", 4096)
    try:
        receipt = json.loads(raw)
    except Exception:
        fail("WINDOW_THUMBNAIL_RECEIPT_INVALID")
    if (type(receipt) is not dict or set(receipt) != {"schema", "stage1Status", "stage1Code", "diagnostic", "file", "pngSha256"} or
            receipt["schema"] != "hongai.window-thumbnail-artifact.v1" or receipt["stage1Status"] not in {"NOT_ACCEPTED", "READ_ONLY_RENDERER_METADATA_OBSERVED"} or
            type(receipt["stage1Code"]) is not str or not re.fullmatch(r"[A-Z0-9_]{1,100}", receipt["stage1Code"])):
        fail("WINDOW_THUMBNAIL_RECEIPT_INVALID")
    diagnostic = receipt["diagnostic"]; validate_thumbnail_diagnostic(diagnostic)
    png = None
    if diagnostic["status"] == "CAPTURED_TOP_STRIP_ONLY":
        if receipt["file"] != "owned-window-thumbnail.png":
            fail("WINDOW_THUMBNAIL_RECEIPT_INVALID")
        png = read_private_thumbnail_file(directory / "owned-window-thumbnail.png", 512 * 1024)
        if validate_thumbnail_png_bytes(png, diagnostic) != receipt["pngSha256"]:
            fail("WINDOW_THUMBNAIL_RECEIPT_INVALID")
    elif receipt["file"] is not None or receipt["pngSha256"] is not None:
        fail("WINDOW_THUMBNAIL_RECEIPT_INVALID")
    if png is not None:
        write_private_new_file(destination / "owned-window-thumbnail.png", png)
    write_private_new_file(destination / "window-thumbnail-diagnostic.json", raw)
    return receipt


def compile_broker(session, home):
    source = Path(__file__).resolve().with_name("gui_probe.m")
    thumbnail_source = source.with_name("window_thumbnail.m")
    if not source.is_file() or source.is_symlink() or not thumbnail_source.is_file() or thumbnail_source.is_symlink():
        fail("TRUSTED_GUI_PROBE_SOURCE_REQUIRED")
    binary = session / "gui-probe"
    environment = {**os.environ, "TMPDIR": str(session / "temp") + "/", "HOME": str(home)}
    for command in (("/usr/bin/clang", "-fobjc-arc", "-fno-modules", "-framework", "AppKit", "-framework", "ApplicationServices", "-framework", "CoreGraphics", "-framework", "ScreenCaptureKit", "-framework", "ImageIO", "-lproc", str(source), str(thumbnail_source), "-o", str(binary)),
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


def run(app_path, archive_path, session_path, *, diagnostic_window_thumbnail=False):
    require_ci(os.environ, sys.platform)
    capability = load_capability()
    home = Path.home().resolve(strict=True)
    require_fresh_profiles(home)
    app, executable = verify_source(app_path, archive_path, capability)
    session = new_session(session_path, os.environ["RUNNER_TEMP"])
    binary = compile_broker(session, home)
    thumbnail_directory = None
    if diagnostic_window_thumbnail:
        thumbnail_directory = session / "thumbnail"
        thumbnail_directory.mkdir(mode=0o700)
    profile = write_fresh_settings(home)
    if {entry.name for entry in profile.iterdir()} != {"developer_settings.json"}:
        fail("UNEXPECTED_DEFAULT_PROFILE_STATE_BEFORE_LAUNCH")
    run_id, one, two = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16)
    command = (str(binary), str(app), str(executable), run_id, one, two)
    if thumbnail_directory is not None:
        command += (str(thumbnail_directory),)
    process = subprocess.Popen(command,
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
        if thumbnail_directory is not None:
            try:
                save_thumbnail_receipt(thumbnail_directory, report)
            except ProbeError as error:
                report["windowThumbnailExportCode"] = error.code
            except Exception:
                report["windowThumbnailExportCode"] = "WINDOW_THUMBNAIL_RECEIPT_UNAVAILABLE"
        return report
    finally:
        process.stdin.close()
        process.stdout.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fresh disposable Mac CI GUI readback only")
    parser.add_argument("--app", required=True)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--diagnostic-window-thumbnail", action="store_true", help="Fresh CI only: optional owned-window top strip after structural failure")
    arguments = parser.parse_args(argv)
    try:
        report = run(arguments.app, arguments.archive, arguments.session, diagnostic_window_thumbnail=arguments.diagnostic_window_thumbnail)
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
