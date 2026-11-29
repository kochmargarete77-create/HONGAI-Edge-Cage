#!/usr/bin/env python3
"""Disposable hosted Windows CI only; normal official launch plus bounded UIA."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import stat
import subprocess
import sys
import threading
import time

PROJECT = Path(__file__).resolve().parents[1]
SCHEMA = "hongai.windows-devtools-uia-probe.v1"
ALWAYS_FALSE = {"metadataReadbackAccepted", "targetContextVerified", "rendererEvaluationAttempted",
                "nativeHardwareReadsCovered", "fullEnvironmentAccepted", "clipboardReadOrWritten",
                "pageBodyOrNetworkRead"}
STRUCTURE_BOOL = {"signatureVerified", "processIdentityVerified", "interactiveDesktopVerified",
                  "initialWindowVerified", "keyboardEventsSent", "newOwnedWindowObserved",
                  "devToolsStructureVerified", "consoleTabIdentified"} | ALWAYS_FALSE
OWNER_COUNTS = {"rootNodeCount", "verifiedDescendantNodeCount", "rejectedNodeCount", "zeroPidNodeCount",
                "verifiedDescendantProcessCount"}
OWNER_CLASSES = {"NONE", "ROOT_IDENTITY_UNKNOWN", "ZERO_PID", "PARENT_CHAIN_UNKNOWN", "IDENTITY_UNKNOWN",
                 "UNRELATED_PARENT", "OTHER_PACKAGE", "OTHER_IMAGE", "PARENT_CREATED_AFTER_CHILD",
                 "OWNER_PROCESS_LIMIT", "IDENTITY_CHANGED"}
UI_CODES = {"NOT_STARTED", "FRESH_GITHUB_HOSTED_WINDOWS_REQUIRED", "OFFICIAL_REGISTERED_PACKAGE_REQUIRED",
            "OFFICIAL_PACKAGE_IDENTITY_MISMATCH", "OFFICIAL_SIGNATURE_REQUIRED", "OFFICIAL_PUBLISHER_REQUIRED",
            "OFFICIAL_PROCESS_NOT_RUNNING", "OFFICIAL_PROCESS_TIME_UNAVAILABLE", "OFFICIAL_PROCESS_IMAGE_UNAVAILABLE",
            "OFFICIAL_PROCESS_PACKAGE_UNAVAILABLE", "OFFICIAL_PROCESS_IDENTITY_CHANGED",
            "INTERACTIVE_DEFAULT_DESKTOP_UNAVAILABLE", "OWNED_WINDOW_LIMIT", "UNIQUE_INITIAL_OWNED_WINDOW_REQUIRED",
            "INITIAL_WINDOW_OWNER_CHANGED", "INITIAL_UIA_OWNER_CHANGED", "OWNED_WINDOW_FOCUS_DENIED",
            "OWNED_WINDOW_NOT_FOCUSED", "SHORTCUT_INPUT_INCOMPLETE", "BOUNDED_NEW_OWNED_DEVTOOLS_WINDOW_NOT_OBSERVED",
            "CANDIDATE_WINDOW_OWNER_CHANGED", "CANDIDATE_UIA_OWNER_CHANGED", "UIA_DESCENDANT_OWNER_CHANGED",
            "UIA_STRUCTURE_LIMIT", "UNIQUE_DEVTOOLS_CONTROL_STRUCTURE_NOT_OBSERVED", "WINDOWS_UIA_STAGE1_UNAVAILABLE",
            "DEVTOOLS_STRUCTURE_ONLY_OBSERVED"}


class ProbeError(Exception):
    pass


def fail(code):
    raise ProbeError(code)


def require_ci(environment, platform):
    if (platform != "win32" or environment.get("GITHUB_ACTIONS") != "true" or
            environment.get("RUNNER_OS") != "Windows" or environment.get("RUNNER_ENVIRONMENT") != "github-hosted" or
            not environment.get("RUNNER_TEMP")):
        fail("FRESH_GITHUB_HOSTED_WINDOWS_REQUIRED")


def plain_chain(path):
    current = Path(path)
    while True:
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            fail("PATH_REPARSE_OR_SYMLINK_REFUSED")
        if current.parent == current:
            break
        current = current.parent


def new_session(raw, runner_temp):
    requested = Path(raw)
    if not requested.is_absolute() or requested.exists() or requested.is_symlink():
        fail("NEW_ABSOLUTE_CI_SESSION_REQUIRED")
    plain_chain(requested.parent)
    plain_chain(Path(runner_temp))
    parent = requested.parent.resolve(strict=True)
    root = Path(runner_temp).resolve(strict=True)
    try:
        parent.relative_to(root)
    except ValueError:
        fail("SESSION_OUTSIDE_RUNNER_TEMP")
    plain_chain(parent)
    selected = parent / requested.name
    selected.mkdir()
    plain_chain(selected)
    (selected / "temp").mkdir()
    return selected


def validate_ready(event):
    if (not isinstance(event, dict) or event.get("type") != "ready" or event.get("startupBaselineOnly") is not False or
            event.get("normalStartupWithFreshDevToolsSetting") is not True or event.get("freshDevToolsSettingWritten") is not True or
            event.get("settingPathMode") != "DOCUMENTED_APPDATA_CLAUDE" or event.get("signatureVerified") is not True or
            event.get("stableOfficialProcessObserved") is not True or event.get("startupObservedSeconds") != 30 or
            event.get("loopbackListenerVerified") is not False or type(event.get("pid")) is not int or
            not 1 <= event["pid"] <= 0xffffffff or type(event.get("processCreatedFileTime")) is not int or
            event["processCreatedFileTime"] <= 0):
        fail("NORMAL_STARTUP_SETTINGS_READY_NOT_VERIFIED")
    return event["pid"], event["processCreatedFileTime"]


def validate_structure(record):
    required = {"schema", "source", "status", "code", "newOwnedWindowCount", "scannedControlCount", "ownerDiagnostics"} | STRUCTURE_BOOL
    if not isinstance(record, dict) or set(record) != required:
        fail("UIA_RECORD_FIELDS_INVALID")
    if (record["schema"] != "hongai.windows-devtools-uia-structure.v1" or
            record["source"] != "OFFICIAL_OWNED_WINDOW_UIA" or record["status"] not in {"OBSERVED", "NOT_OBSERVED"} or
            record["code"] not in UI_CODES):
        fail("UIA_RECORD_ENUM_INVALID")
    if any(type(record[key]) is not bool for key in STRUCTURE_BOOL):
        fail("UIA_RECORD_BOOLEAN_INVALID")
    if any(record[key] for key in ALWAYS_FALSE):
        fail("UNSUPPORTED_ADOPTION_CLAIM_REFUSED")
    if (type(record["newOwnedWindowCount"]) is not int or not 0 <= record["newOwnedWindowCount"] <= 2 or
            type(record["scannedControlCount"]) is not int or not 0 <= record["scannedControlCount"] <= 1024):
        fail("UIA_RECORD_COUNT_INVALID")
    ownership = record["ownerDiagnostics"]
    if (not isinstance(ownership, dict) or set(ownership) != OWNER_COUNTS | {"firstRejectedOwnerClass"} or
            ownership["firstRejectedOwnerClass"] not in OWNER_CLASSES or
            any(type(ownership[key]) is not int or not 0 <= ownership[key] <= 1024 for key in OWNER_COUNTS) or
            ownership["verifiedDescendantProcessCount"] > 16 or ownership["zeroPidNodeCount"] > ownership["rejectedNodeCount"] or
            sum(ownership[key] for key in ("rootNodeCount", "verifiedDescendantNodeCount", "rejectedNodeCount")) > record["scannedControlCount"] or
            (ownership["rejectedNodeCount"] == 0) != (ownership["firstRejectedOwnerClass"] == "NONE")):
        fail("UIA_OWNER_DIAGNOSTICS_INVALID")
    if record["code"] == "UIA_DESCENDANT_OWNER_CHANGED" and ownership["rejectedNodeCount"] < 1:
        fail("UIA_OWNER_REJECTION_EVIDENCE_MISSING")
    if record["status"] == "OBSERVED":
        if (record["code"] != "DEVTOOLS_STRUCTURE_ONLY_OBSERVED" or not all(record[key] for key in STRUCTURE_BOOL - ALWAYS_FALSE) or
                record["newOwnedWindowCount"] < 1 or record["scannedControlCount"] < 1):
            fail("UIA_STRUCTURE_EVIDENCE_INCOMPLETE")
        if ownership["rejectedNodeCount"] or ownership["rootNodeCount"] < 1:
            fail("UIA_STRUCTURE_OWNER_EVIDENCE_INCOMPLETE")
    elif record["devToolsStructureVerified"] or record["consoleTabIdentified"] or record["code"] == "DEVTOOLS_STRUCTURE_ONLY_OBSERVED":
        fail("UIA_STRUCTURE_STATUS_CONTRADICTS_EVIDENCE")
    return record


def source_file(path):
    plain_chain(Path(path))
    selected = Path(path).resolve(strict=True)
    plain_chain(selected)
    if not selected.is_file() or selected.stat().st_size > 128 * 1024:
        fail("BOUNDED_PROBE_SOURCE_REQUIRED")
    return selected


def ps_command(script, *arguments):
    system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    executable = system / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not executable.is_file():
        fail("WINDOWS_POWERSHELL5_REQUIRED")
    return [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script), *map(str, arguments)]


def read_lines(stream, messages):
    total = 0
    try:
        for line in iter(lambda: stream.readline(16385), b""):
            total += len(line)
            if len(line) > 16384 or total > 256 * 1024:
                messages.put(("protocol_error", None))
                return
            try:
                item = json.loads(line.decode("utf-8-sig"))
            except (ValueError, UnicodeError):
                messages.put(("protocol_error", None))
                return
            messages.put(("event", item))
    finally:
        messages.put(("eof", None))


def wait_event(messages, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        fail("LAUNCHER_PROTOCOL_TIMEOUT")
    try:
        kind, event = messages.get(timeout=remaining)
    except queue.Empty:
        fail("LAUNCHER_PROTOCOL_TIMEOUT")
    if kind != "event" or not isinstance(event, dict):
        fail("LAUNCHER_PROTOCOL_INVALID_OR_ENDED")
    return event


def run(args):
    require_ci(os.environ, sys.platform)
    session = new_session(args.session_directory, os.environ["RUNNER_TEMP"])
    launcher = source_file(args.launcher)
    agent = source_file(Path(__file__).with_name("uia_stage1.ps1"))
    environment = dict(os.environ, TEMP=str(session / "temp"), TMP=str(session / "temp"), PYTHONDONTWRITEBYTECODE="1")
    result = {"schema": SCHEMA, "source": "ACTUAL_OFFICIAL_NORMAL_STARTUP_AND_OWNED_UIA",
              "status": "NOT_OBSERVED", "code": "NOT_STARTED", "scope": "WINDOW_STRUCTURE_ONLY_NO_RENDERER_EVALUATION",
              "settingsWritten": False, "normalStartupVerified": False, "cleanupVerified": False,
              "launcherSourceSHA256": hashlib.sha256(launcher.read_bytes()).hexdigest(),
              "uiaSourceSHA256": hashlib.sha256(agent.read_bytes()).hexdigest(), "uia": None,
              "profileDeletionAttempted": False, "defaultProfileDisposedByRunner": True,
              "nativeHardwareReadsCovered": False, "fullEnvironmentAccepted": False}
    messages = queue.Queue(maxsize=64)
    command = ps_command(launcher, "-SessionDirectory", session / "launcher", "-TimeoutSeconds", 150,
                         "-StartupBaseline", "-FreshCiDevToolsSetting")
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               env=environment, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    reader = threading.Thread(target=read_lines, args=(process.stdout, messages), daemon=True)
    reader.start()
    deadline = time.monotonic() + 110
    finished = None
    try:
        events = 0
        while True:
            event = wait_event(messages, deadline)
            events += 1
            if events > 16:
                fail("LAUNCHER_EVENT_LIMIT")
            if event.get("type") == "fresh_devtools_setting":
                if result["settingsWritten"] or event.get("createdNew") is not True or event.get("beforeProfilesAbsentVerified") is not True:
                    fail("FRESH_SETTINGS_CREATION_NOT_VERIFIED")
                result["settingsWritten"] = True
            elif event.get("type") == "ready":
                official_pid, created = validate_ready(event)
                if not result["settingsWritten"]:
                    fail("FRESH_SETTINGS_EVENT_REQUIRED")
                result["normalStartupVerified"] = True
                completed = subprocess.run(ps_command(agent, "-OfficialPid", official_pid, "-ExpectedCreated", created),
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment, timeout=45,
                                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                if len(completed.stdout) > 16384:
                    fail("UIA_OUTPUT_LIMIT")
                try:
                    result["uia"] = validate_structure(json.loads(completed.stdout.decode("utf-8-sig")))
                except (ValueError, UnicodeError):
                    fail("UIA_JSON_INVALID")
                result["code"] = result["uia"]["code"]
                if result["uia"]["status"] == "OBSERVED" and completed.returncode == 0:
                    result["status"] = "OBSERVED"
                break
            elif event.get("type") == "error":
                result["code"] = "OFFICIAL_STARTUP_SETTINGS_EXPERIMENT_FAILED"
                break
            elif event.get("type") == "finished":
                finished = event
                result["code"] = "OFFICIAL_STARTUP_ENDED_BEFORE_READY"
                break
            else:
                fail("UNEXPECTED_LAUNCHER_EVENT")
    except ProbeError as error:
        result["code"] = str(error)
    except subprocess.TimeoutExpired:
        result["code"] = "UIA_WORKER_HARD_TIMEOUT"
    except Exception:
        result["code"] = "WINDOWS_UIA_EXPERIMENT_UNAVAILABLE"
    finally:
        try:
            if process.poll() is None:
                process.stdin.write(b"stop\n")
                process.stdin.flush()
                process.stdin.close()
        except (OSError, ValueError):
            pass
        cleanup_deadline = time.monotonic() + 35
        while finished is None and time.monotonic() < cleanup_deadline:
            try:
                event = wait_event(messages, cleanup_deadline)
                if event.get("type") == "finished":
                    finished = event
            except ProbeError:
                break
        try:
            process.wait(timeout=max(1, cleanup_deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            # Never guess which official processes belong to us. The launcher
            # retains its own 150s stop/identity/cleanup deadline.
            result["code"] = "OWNED_LAUNCHER_CLEANUP_NOT_CONFIRMED"
        result["cleanupVerified"] = bool(finished and finished.get("cleanupVerified") is True and
                                         finished.get("normalStartupWithFreshDevToolsSetting") is True)
        if not result["cleanupVerified"]:
            result["status"] = "NOT_OBSERVED"
        target = session / "windows-uia-outcome.json"
        with target.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, ensure_ascii=True, indent=2)
            stream.write("\n")
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0 if result["status"] == "OBSERVED" and result["cleanupVerified"] else 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session-directory", required=True)
    parser.add_argument("--launcher", default=str(PROJECT / "native-renderer-attachment/windows_ci_probe.ps1"))
    args = parser.parse_args()
    try:
        return run(args)
    except ProbeError as error:
        print(json.dumps({"schema": SCHEMA, "status": "NOT_OBSERVED", "code": str(error), "fullEnvironmentAccepted": False}))
        return 3
    except Exception:
        print(json.dumps({"schema": SCHEMA, "status": "NOT_OBSERVED", "code": "CI_SETUP_UNAVAILABLE", "fullEnvironmentAccepted": False}))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
