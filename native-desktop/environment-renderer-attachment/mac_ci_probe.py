#!/usr/bin/env python3
"""Disposable GitHub macOS-only signed-app debugger startup/cleanup helper.

No CDP commands, page content, credentials, client code changes, or host network
changes. stdout is a small JSON-lines control channel, never raw app/tool output.
"""
from __future__ import annotations

import json
import importlib.util
import os
from pathlib import Path
import plistlib
import re
import secrets
import selectors
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

MAX_RUNTIME = 90
BASELINE_OBSERVATION_SECONDS = 30
MAX_PROFILE_BYTES = 256 * 1024 * 1024
MAX_PROFILE_ENTRIES = 4096
MAX_PROCESS_OUTPUT = 1024 * 1024
MAX_STARTUP_CAPTURE = 16 * 1024
MAX_STARTUP_OBSERVED = 1024 * 1024
PROJECT = Path(__file__).resolve().parents[1]


def load_static_audit(project=PROJECT):
    # Local and published native-desktop sources have two explicit layouts.
    # Never search user paths or accept an environment-based module override.
    project = project.resolve()
    for name in ("native-capability-audit", "environment-capabilities"):
        module_path = project / name / "audit_macos_app.py"
        try:
            if not module_path.is_file() or module_path.is_symlink():
                continue
            resolved = module_path.resolve(strict=True)
            resolved.relative_to(project)
            if resolved != module_path:
                continue
            spec = importlib.util.spec_from_file_location("_hongai_static_macos_audit", resolved)
            if spec is None or spec.loader is None:
                return None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        except Exception:
            return None
    return None


static_audit = load_static_audit()


class ProbeError(Exception):
    def __init__(self, code, details=None):
        super().__init__(code)
        self.code = code
        self.details = details


def fail(code):
    raise ProbeError(code)


def require_disposable_ci(platform, environment):
    if (platform != "darwin" or environment.get("GITHUB_ACTIONS") != "true" or
            environment.get("RUNNER_OS") != "macOS" or
            environment.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("DISPOSABLE_GITHUB_HOSTED_MACOS_REQUIRED")
    if not environment.get("RUNNER_TEMP"):
        fail("CI_RUNNER_TEMP_REQUIRED")


def default_profile_candidates(home):
    return (home / "Library/Application Support/Claude",
            home / "Library/Application Support/Claude-Data",
            home / "Library/Containers/com.anthropic.claudefordesktop")


def default_profile_absent(candidates):
    return not any(path.exists() or path.is_symlink() for path in candidates)


def parse_control_message(data):
    if not data:
        return "EOF"
    if len(data) > 4096 or data.strip() not in (b"stop", b'{"action":"stop"}', b'{"type":"stop"}'):
        fail("PROBE_CONTROL_MESSAGE_NOT_ALLOWED")
    return "CONTROL"


def poll_control():
    # Our orchestrator pipe only; the official application's stdin is untouched.
    with selectors.DefaultSelector() as selector:
        selector.register(sys.stdin.buffer, selectors.EVENT_READ)
        if not selector.select(0):
            return None
        return parse_control_message(os.read(sys.stdin.fileno(), 4097))


def check_startup_cancellation():
    if poll_control() is not None:
        fail("CI_PROBE_CANCELLED_BEFORE_READY")


def prepare_session(raw, runner_temp):
    path = Path(raw)
    try:
        if not path.is_absolute() or path.exists() or path.is_symlink():
            fail("NEW_ABSOLUTE_CI_SESSION_REQUIRED")
        approved = Path(runner_temp).resolve(strict=True)
        parent = path.parent.resolve(strict=True)
        parent.relative_to(approved)
        target = parent / path.name
        target.mkdir(mode=0o700)
        for name in ("temp",):
            (target / name).mkdir(mode=0o700)
        return target
    except ProbeError:
        raise
    except Exception:
        fail("CI_SESSION_DIRECTORY_NOT_APPROVED")


def require_unused_debug_port(port):
    if type(port) is not int or not 49152 <= port <= 65535:
        fail("RANDOM_HIGH_DEBUG_PORT_REQUIRED")
    code, listeners = bounded_command(("/usr/sbin/lsof", "-nP", "-iTCP:" + str(port),
                                       "-sTCP:LISTEN", "-Fpn"), 32768)
    # lsof's documented no-selection result is 1. An unexpected error or
    # malformed successful observation is not evidence of an unused port.
    if code == 1 and not listeners.strip():
        return
    if code == 0 and listeners.strip():
        fail("DEBUG_PORT_ALREADY_LISTENING")
    fail("DEBUG_PORT_PRECHECK_UNAVAILABLE")


def select_unused_debug_port():
    for _ in range(16):
        check_startup_cancellation()
        port = 49152 + secrets.randbelow(16384)
        try:
            # Local bind only; never connect or make a public request. The
            # reservation is released before normal LaunchServices activation.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind(("127.0.0.1", port))
                require_unused_debug_port(port)
            return port
        except OSError:
            continue
        except ProbeError as error:
            if error.code != "DEBUG_PORT_ALREADY_LISTENING":
                raise
    fail("UNUSED_RANDOM_HIGH_DEBUG_PORT_NOT_FOUND")


def read_endpoint(profile):
    path = profile / "DevToolsActivePort"
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 4096:
            fail("TEMP_PROFILE_ENDPOINT_INVALID")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as file:
            opened = os.fstat(file.fileno())
            if (info.st_dev, info.st_ino, info.st_size) != (opened.st_dev, opened.st_ino, opened.st_size):
                fail("TEMP_PROFILE_ENDPOINT_CHANGED")
            data = file.read(4097)
        if len(data) != info.st_size:
            fail("TEMP_PROFILE_ENDPOINT_INVALID")
        rows = data.decode("ascii").splitlines()
        if len(rows) != 2 or not re.fullmatch(r"[0-9]{1,5}", rows[0]) or not re.fullmatch(r"/devtools/browser/[A-Za-z0-9-]{1,128}", rows[1]):
            fail("TEMP_PROFILE_ENDPOINT_INVALID")
        port = int(rows[0])
        if not 1024 <= port <= 65535:
            fail("TEMP_PROFILE_ENDPOINT_INVALID")
        return port
    except FileNotFoundError:
        return None
    except ProbeError:
        raise
    except Exception:
        fail("TEMP_PROFILE_ENDPOINT_UNAVAILABLE")


def bounded_command(arguments, maximum, timeout=3, owned_executable=None, environment=None):
    if arguments[0] not in ("/bin/ps", "/usr/sbin/lsof") and not (owned_executable is not None and arguments[0] == str(owned_executable)):
        fail("READ_ONLY_TOOL_NOT_ALLOWED")
    process = None
    try:
        process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, shell=False,
                                   env=environment if owned_executable is not None and environment is not None else {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"})
        deadline, output = time.monotonic() + timeout, bytearray()
        with selectors.DefaultSelector() as selector:
            os.set_blocking(process.stdout.fileno(), False)
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    fail("READ_ONLY_TOOL_TIMED_OUT")
                for key, _ in selector.select(min(remaining, 0.2)):
                    try:
                        data = os.read(key.fd, 4096)
                    except BlockingIOError:
                        continue
                    if not data:
                        selector.unregister(key.fileobj)
                    elif len(output) + len(data) > maximum:
                        fail("READ_ONLY_TOOL_OUTPUT_LIMIT")
                    else:
                        output.extend(data)
            code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        return code, bytes(output)
    except ProbeError:
        raise
    except Exception:
        fail("READ_ONLY_TOOL_UNAVAILABLE")
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=2)
                except Exception:
                    pass
            process.stdout.close()


def parse_processes(data):
    if len(data) > MAX_PROCESS_OUTPUT:
        fail("PROCESS_OBSERVATION_LIMIT")
    result = {}
    for line in data.decode("utf-8", errors="replace").splitlines():
        parts = line.split(None, 8)
        if len(parts) != 9 or not all(value.isdecimal() for value in parts[:3]):
            continue
        pid, parent, group = (int(value) for value in parts[:3])
        if pid > 1:
            result[pid] = {"parent": parent, "group": group,
                           "start": " ".join(parts[3:8]), "command": parts[8]}
    return result


def snapshot_processes():
    code, data = bounded_command(("/bin/ps", "-axo", "pid=,ppid=,pgid=,lstart=,comm="), MAX_PROCESS_OUTPUT)
    if code != 0:
        fail("PROCESS_OBSERVATION_UNAVAILABLE")
    return parse_processes(data)


def has_claude_process(rows):
    return any(Path(row["command"]).name == "Claude" or
               Path(row["command"]).name.startswith("Claude Helper") for row in rows.values())


def update_owned(rows, group, bundle, owned):
    # group is the real NSRunningApplication PID retained by the caller. A
    # matching bundle path alone does not authorize a separate app instance.
    for pid, stamp in tuple(owned.items()):
        if pid in rows and rows[pid]["start"] != stamp:
            fail("TEST_PROCESS_IDENTITY_CHANGED")
    root = rows.get(group)
    if root is not None and (group in owned or root["command"].startswith(str(bundle) + "/")):
        owned[group] = root["start"]
    changed = True
    while changed:
        changed = False
        for pid, row in rows.items():
            if pid in owned or not row["command"].startswith(str(bundle) + "/"):
                continue
            parent = row.get("parent")
            if parent in rows and owned.get(parent) == rows[parent]["start"]:
                owned[pid] = row["start"]
                changed = True


def verify_listener(data, port, rows, owned):
    if len(data) > 32768:
        fail("LISTENER_OBSERVATION_LIMIT")
    pid, listeners = None, []
    for line in data.decode("ascii", errors="replace").splitlines():
        if re.fullmatch(r"p[0-9]+", line):
            pid = int(line[1:])
        elif line.startswith("n"):
            if line[1:] != "127.0.0.1:" + str(port):
                fail("DEBUG_LISTENER_NOT_EXCLUSIVELY_IPV4_LOOPBACK")
            if pid not in rows or owned.get(pid) != rows[pid]["start"]:
                fail("DEBUG_LISTENER_NOT_OWNED_BY_TEST")
            listeners.append(pid)
    if len(listeners) > 1:
        fail("MULTIPLE_DEBUG_LISTENERS_REFUSE_TEST")
    return len(listeners) == 1


def profile_budget(session):
    total, entries = 0, 0
    pending = [session]
    while pending:
        directory = pending.pop()
        try:
            if directory.is_symlink():
                fail("TEST_SESSION_DIRECTORY_CHANGED")
            paths = os.scandir(directory)
        except FileNotFoundError:
            continue
        with paths:
            for entry in paths:
                entries += 1
                if entries > MAX_PROFILE_ENTRIES:
                    fail("TEST_SESSION_ENTRY_LIMIT")
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    total += info.st_size
                    if total > MAX_PROFILE_BYTES:
                        fail("TEST_SESSION_STORAGE_LIMIT")
    return total


def cleanup_owned(process, bundle, owned):
    # Never global-pkill Claude. Only this fresh CI invocation's recorded group
    # and exact start-time-matching descendants of its unique bundle are stopped.
    for sig, seconds in ((signal.SIGTERM, 4), (signal.SIGKILL, 2)):
        process.poll()
        rows = snapshot_processes()
        update_owned(rows, process.pid, bundle, owned)
        targets = [pid for pid, stamp in owned.items() if pid in rows and rows[pid]["start"] == stamp]
        for pid in sorted(targets, key=lambda value: value == process.pid):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            process.poll()  # Reap our direct child rather than count its zombie.
            rows = snapshot_processes()
            if not any(pid in rows and rows[pid]["start"] == stamp for pid, stamp in owned.items()):
                try:
                    process.wait(timeout=1)
                except Exception:
                    pass
                # A same-bundle process that was never tied to our verified
                # ancestry is not ours to kill, and is not verified cleanup.
                return not any(row["command"].startswith(str(bundle) + "/")
                               for row in rows.values())
            time.sleep(0.1)
    return False


def signed_executable(raw_app):
    if static_audit is None:
        fail("STATIC_SIGNATURE_AUDIT_MODULE_UNAVAILABLE")
    try:
        app = Path(raw_app)
        if not app.is_absolute() or app.is_symlink() or app.suffix != ".app":
            fail("ABSOLUTE_SIGNED_OFFICIAL_APP_REQUIRED")
        app = app.resolve(strict=True)
        info_path, info_stat = static_audit._inside_file(app, "Contents/Info.plist", static_audit.PLIST_LIMIT)
        with static_audit._open_regular(info_path, info_stat) as file:
            info = plistlib.loads(file.read(static_audit.PLIST_LIMIT + 1))
        name = info.get("CFBundleExecutable")
        if info.get("CFBundleIdentifier") != static_audit.BUNDLE_ID or not isinstance(name, str) or not name or name in (".", "..") or any(char in name for char in "/\\\r\n\0"):
            fail("OFFICIAL_APP_IDENTITY_INVALID")
        executable, _ = static_audit._inside_file(app, "Contents/MacOS/" + name, static_audit.MAX_EXECUTABLE_BYTES)
        code, _, _ = static_audit._run_bounded((static_audit.TOOL, "--verify", "--deep", "--strict", "-R=" + static_audit.REQUIREMENT, str(app)), 30)
        if code != 0:
            fail("OFFICIAL_APP_SIGNATURE_NOT_VERIFIED")
        return app, executable
    except ProbeError:
        raise
    except Exception:
        fail("OFFICIAL_APP_INSPECTION_UNAVAILABLE")


def compile_workspace_broker(session, home):
    source = Path(__file__).resolve().with_name("mac_launch_workspace.m")
    binary = session / "mac-launch-workspace"
    if not source.is_file() or source.is_symlink() or binary.exists():
        fail("TRUSTED_WORKSPACE_SOURCE_REQUIRED")
    environment = {"HOME": str(home), "TMPDIR": str(session / "temp") + "/",
                   "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C",
                   "CLANG_MODULE_CACHE_PATH": str(session / "clang-module-cache")}
    commands = (("/usr/bin/clang", "-fobjc-arc", "-fno-modules", "-framework", "AppKit", str(source), "-o", str(binary)),
                ("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", str(binary)),
                ("/usr/bin/codesign", "--verify", "--strict", str(binary)))
    for command in commands:
        check_startup_cancellation()
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, cwd=session, env=environment, timeout=30,
                                    shell=False, check=False)
        except Exception:
            fail("TRUSTED_WORKSPACE_BROKER_BUILD_UNAVAILABLE")
        if result.returncode != 0:
            fail("TRUSTED_WORKSPACE_BROKER_BUILD_FAILED")
    if not binary.is_file() or binary.is_symlink():
        fail("TRUSTED_WORKSPACE_BROKER_NOT_ESTABLISHED")
    binary.chmod(0o700)
    return binary


def parse_workspace_handoff(data, requested_ms, observed_ms):
    if len(data) > 4096:
        fail("WORKSPACE_HANDOFF_LIMIT")
    try:
        value = json.loads(data)
    except Exception:
        fail("WORKSPACE_HANDOFF_INVALID")
    if type(value) is not dict:
        fail("WORKSPACE_HANDOFF_INVALID")
    if value.get("type") == "error":
        code = value.get("code")
        safe_code = code if type(code) is str and re.fullmatch(r"[A-Z0-9_]{1,90}", code) else "WORKSPACE_HANDOFF_INVALID"
        details = None
        if (value.get("nativeErrorDomain") in ("NSCOCOA", "NSPOSIX", "NSOSSTATUS", "OTHER") and
                type(value.get("nativeErrorCode")) is int and -(2**31) <= value["nativeErrorCode"] < 2**31):
            details = {"nativeErrorDomain": value["nativeErrorDomain"], "nativeErrorCode": value["nativeErrorCode"]}
        raise ProbeError(safe_code, details)
    if (set(value) != {"type", "pid", "executableMatches", "bundleMatches", "launchEpochMillis"} or
            value.get("type") != "launched" or value.get("executableMatches") is not True or
            value.get("bundleMatches") is not True or type(value.get("pid")) is not int or value["pid"] <= 1 or
            type(value.get("launchEpochMillis")) is not int or
            not requested_ms - 1500 <= value["launchEpochMillis"] <= observed_ms + 1000):
        fail("WORKSPACE_HANDOFF_IDENTITY_NOT_VERIFIED")
    return value


class WorkspaceApplication:
    def __init__(self, pid, stamp):
        self.pid, self.stamp, self.returncode = pid, stamp, None

    def poll(self):
        row = snapshot_processes().get(self.pid)
        if row is None:
            self.returncode = 1  # Internal liveness sentinel, never an app exit code.
        elif row["start"] != self.stamp:
            fail("TEST_PROCESS_IDENTITY_CHANGED")
        return self.returncode

    def wait(self, timeout=1):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.poll() is not None:
                return
            time.sleep(0.05)
        fail("OWNED_APPLICATION_STILL_RUNNING")

    def exit_metadata(self):
        return {"observed": False, "exitCode": None, "signalNumber": None, "signalName": None,
                "terminationObserved": self.returncode is not None,
                "exitStatusSource": "NSWORKSPACE_PID_LIVENESS_NO_EXIT_STATUS"}


def launch_workspace_application(binary, app, executable, session, home, port, startup_baseline=False):
    if type(startup_baseline) is not bool:
        fail("CI_PROBE_MODE_INVALID")
    if startup_baseline:
        if port is not None:
            fail("BASELINE_MUST_NOT_REQUEST_DEBUG_PORT")
        launch_argument = "STARTUP_BASELINE"
    else:
        require_unused_debug_port(port)
        launch_argument = str(port)
    requested = int(time.time() * 1000)
    code, output = bounded_command((str(binary), str(app), str(executable), launch_argument,
                                    str(home), str(session / "temp")), 4096, timeout=20,
                                   owned_executable=binary,
                                   environment={"HOME": str(home), "TMPDIR": str(session / "temp") + "/",
                                                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"})
    handoff = parse_workspace_handoff(output, requested, int(time.time() * 1000))
    if code != 0:
        fail("WORKSPACE_BROKER_DID_NOT_COMPLETE")
    rows = snapshot_processes()
    row = rows.get(handoff["pid"])
    if row is None or row["command"] not in (str(executable), executable.name):
        fail("WORKSPACE_APPLICATION_PID_NOT_VERIFIED")
    return WorkspaceApplication(handoff["pid"], row["start"])


def baseline_process_rows(process, app, executable, owned):
    returncode = process.poll()
    rows = snapshot_processes()
    if returncode is not None:
        # A fresh same-executable PID could be a normal self-reexec/handoff.
        # Observing its path does not establish its ownership or authorize kill.
        if any(pid not in owned and row["command"] == str(executable)
               for pid, row in rows.items()):
            fail("PROCESS_HANDOFF_UNRESOLVED")
        fail("OFFICIAL_BASELINE_PROCESS_EXITED")
    update_owned(rows, process.pid, app, owned)
    return rows


def observe_startup_baseline(process, app, executable, session, owned):
    started = time.monotonic()
    while True:
        check_startup_cancellation()
        baseline_process_rows(process, app, executable, owned)
        profile_budget(session)  # Own CI session only, never default app data.
        elapsed = time.monotonic() - started
        if elapsed >= BASELINE_OBSERVATION_SECONDS:
            return BASELINE_OBSERVATION_SECONDS
        time.sleep(min(0.2, BASELINE_OBSERVATION_SECONDS - elapsed))


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def process_exit_metadata(returncode):
    # Darwin signal numbers are explicit so Windows pure fixtures cannot turn a
    # POSIX signal into a fabricated ordinary exit code.
    names = {1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP",
             6: "SIGABRT", 7: "SIGEMT", 8: "SIGFPE", 9: "SIGKILL", 10: "SIGBUS",
             11: "SIGSEGV", 12: "SIGSYS", 13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM",
             16: "SIGURG", 17: "SIGSTOP", 18: "SIGTSTP", 19: "SIGCONT", 20: "SIGCHLD",
             21: "SIGTTIN", 22: "SIGTTOU", 23: "SIGIO", 24: "SIGXCPU", 25: "SIGXFSZ",
             26: "SIGVTALRM", 27: "SIGPROF", 28: "SIGWINCH", 29: "SIGINFO", 30: "SIGUSR1", 31: "SIGUSR2"}
    if returncode is None:
        return {"observed": False, "exitCode": None, "signalNumber": None, "signalName": None}
    if type(returncode) is not int:
        fail("PROCESS_EXIT_METADATA_INVALID")
    if returncode < 0:
        number = -returncode
        return {"observed": True, "exitCode": None, "signalNumber": number,
                "signalName": names.get(number, "UNKNOWN_SIGNAL")}
    return {"observed": True, "exitCode": returncode, "signalNumber": None, "signalName": None}


def classify_startup_output(streams):
    # Fixed observations only. Never export matches, lines, arguments, paths,
    # URLs, variable names/values, or arbitrary application-provided text.
    codes = set()
    for data in streams:
        text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", data.decode("utf-8", errors="replace"))
        rejection = r"\b(?:unknown|unrecognized|unrecognised|unsupported|unexpected|invalid)(?:\s+command[- ]line)?\s+(?:options?|arguments?|flags?|switch(?:es)?)\b"
        explicit_flag = False
        for name, code in (("user-data-dir", "USER_DATA_DIR_ARGUMENT_REJECTED"),
                           ("remote-debugging-port", "REMOTE_DEBUGGING_PORT_ARGUMENT_REJECTED"),
                           ("remote-debugging-address", "REMOTE_DEBUGGING_ADDRESS_ARGUMENT_REJECTED")):
            if re.search(rejection + r"[^\r\n]{0,160}--?" + name + r"\b", text, re.IGNORECASE):
                codes.add(code)
                explicit_flag = True
        if not explicit_flag and re.search(rejection, text, re.IGNORECASE):
            codes.add("OTHER_STARTUP_ARGUMENT_EXPLICITLY_REJECTED")
        patterns = (
            (r"\bremote[- ]debugging\b[^\r\n]{0,80}\b(?:not allowed|disabled|not supported)\b", "REMOTE_DEBUGGING_EXPLICITLY_DISABLED"),
            (r"\bLibrary not loaded:|\bdyld(?:\[\d+\])?:[^\r\n]{0,100}\b(?:Symbol not found|missing symbol)\b", "DYNAMIC_LIBRARY_LOAD_FAILURE_REPORTED"),
            (r"\b(?:HOME|TMPDIR)\b[^\r\n]{0,80}\b(?:not set|is unset|is empty|not defined|is invalid|not a directory)\b", "HOME_OR_TEMP_VARIABLE_FAILURE_REPORTED"),
            (r"\b(?:NSHomeDirectory[^\r\n]{0,40}failed|failed to (?:get|resolve) (?:the )?user data (?:path|directory))\b", "USER_DATA_PATH_RESOLUTION_FAILURE_REPORTED"),
            (r"\b(?:cannot|failed to) connect to (?:the )?window\s*server\b|\b(?:no\s+|requires?\s+(?:a\s+)?)GUI session\b", "GUI_SESSION_FAILURE_REPORTED"),
            (r"\b(?:EACCES|EPERM)\b[^\r\n]{0,80}\b(?:permission denied|operation not permitted)\b", "FILESYSTEM_PERMISSION_FAILURE_REPORTED"),
            (r"\b(?:failed to initialize|initialization failed for) (?:the )?app sandbox\b", "APP_SANDBOX_INITIALIZATION_FAILURE_REPORTED"),
            (r"\brunning as root without --no-sandbox\b", "ROOT_CONTEXT_EXPLICITLY_REJECTED"),
            (r"\b(?:missing|required)[^\r\n]{0,80}\benvironment variable\b|\benvironment variable\b[^\r\n]{0,80}\b(?:not set|is required|is missing)\b", "REQUIRED_ENVIRONMENT_VARIABLE_FAILURE_REPORTED"),
            (r"\b(?:unknown|unrecognized|unrecognised) command\b", "APPLICATION_COMMAND_EXPLICITLY_REJECTED"),
        )
        for pattern, code in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                codes.add(code)
    if not codes:
        codes.add("NO_KNOWN_STARTUP_PATTERN" if any(streams) else "NO_STARTUP_OUTPUT_OBSERVED")
    return sorted(codes)


class StartupDiagnostics:
    def __init__(self, process):
        self.lock = threading.Lock()
        self.buffers = {"stdout": bytearray(), "stderr": bytearray()}
        self.counts = {"stdout": 0, "stderr": 0}
        self.eof = {"stdout": False, "stderr": False}
        self.limit_reached, self.read_failed = False, False
        self.streams = {"stdout": process.stdout, "stderr": process.stderr}
        self.threads = []
        for name, stream in self.streams.items():
            worker = threading.Thread(target=self._read, args=(name, stream), daemon=True)
            self.threads.append(worker)
            worker.start()

    def _read(self, name, stream):
        try:
            while True:
                data = stream.read1(4096) if hasattr(stream, "read1") else stream.read(4096)
                if not data:
                    with self.lock:
                        self.eof[name] = True
                    return
                with self.lock:
                    self.counts[name] += len(data)
                    remaining = MAX_STARTUP_CAPTURE - sum(len(value) for value in self.buffers.values())
                    self.buffers[name].extend(data[:max(0, remaining)])
                    if sum(self.counts.values()) > MAX_STARTUP_OBSERVED:
                        self.limit_reached = True
                        return
        except Exception:
            with self.lock:
                self.read_failed = True

    def check_limit(self):
        with self.lock:
            if self.limit_reached:
                fail("STARTUP_DIAGNOSTIC_OBSERVATION_LIMIT")

    def project_and_clear(self):
        # Called after owned-process cleanup. A still-open inherited pipe is
        # recorded incomplete, never waited on indefinitely or exposed raw.
        for worker in self.threads:
            worker.join(timeout=0.5)
        with self.lock:
            values = tuple(bytes(self.buffers[name]) for name in ("stdout", "stderr"))
            captured = sum(map(len, values))
            codes = classify_startup_output(values)
            if self.limit_reached:
                codes.append("STARTUP_DIAGNOSTIC_OBSERVATION_LIMIT")
            if self.read_failed:
                codes.append("STARTUP_DIAGNOSTIC_PIPE_READ_FAILED")
            result = {"stdoutBytesObserved": self.counts["stdout"], "stderrBytesObserved": self.counts["stderr"],
                      "capturedBytes": captured, "captureLimitBytes": MAX_STARTUP_CAPTURE,
                      "captureTruncated": sum(self.counts.values()) > captured,
                      "pipesReachedEOF": all(self.eof.values()), "observedLimitReached": self.limit_reached,
                      "codes": sorted(set(codes)), "rawTextExported": False,
                      "interpretation": "OUTPUT_PATTERNS_NOT_CONFIRMED_ROOT_CAUSE"}
            for value in self.buffers.values():
                value[:] = b"\0" * len(value)
                value.clear()
        for name, stream in self.streams.items():
            index = 0 if name == "stdout" else 1
            if not self.threads[index].is_alive():
                stream.close()
        return result


def run_probe(raw_app, raw_session, startup_baseline=False):
    require_disposable_ci(sys.platform, os.environ)
    if type(startup_baseline) is not bool:
        fail("CI_PROBE_MODE_INVALID")
    check_startup_cancellation()
    home = Path.home()
    candidates = default_profile_candidates(home)
    if not default_profile_absent(candidates):
        fail("EXISTING_DEFAULT_CLAUDE_PROFILE_REFUSES_TEST")
    if has_claude_process(snapshot_processes()):
        fail("EXISTING_CLAUDE_PROCESS_REFUSES_TEST")
    app, executable = signed_executable(raw_app)
    session = prepare_session(raw_session, os.environ["RUNNER_TEMP"])
    process, owned, failure, launch_error = None, {}, None, None
    startup_observed = 0
    phase, natural_exit, clean = "BUILDING_TRUSTED_WORKSPACE_BROKER", process_exit_metadata(None), None
    try:
        broker = compile_workspace_broker(session, home)
        check_startup_cancellation()
        port = None if startup_baseline else select_unused_debug_port()
        # Check again after compilation/port selection, immediately before
        # activating the official application. Never reuse a live profile.
        if not default_profile_absent(candidates):
            fail("EXISTING_DEFAULT_CLAUDE_PROFILE_REFUSES_TEST")
        if has_claude_process(snapshot_processes()):
            fail("EXISTING_CLAUDE_PROCESS_REFUSES_TEST")
        phase = "REQUESTING_PUBLIC_NS_WORKSPACE_LAUNCH"
        if startup_baseline:
            process = launch_workspace_application(broker, app, executable, session, home, port, startup_baseline=True)
        else:
            process = launch_workspace_application(broker, app, executable, session, home, port)
        owned[process.pid] = process.stamp
        deadline = time.monotonic() + MAX_RUNTIME
        if startup_baseline:
            phase = "OBSERVING_NORMAL_OFFICIAL_STARTUP"
            startup_observed = observe_startup_baseline(process, app, executable, session, owned)
            emit({"type": "ready", "startupBaselineOnly": True, "signatureVerified": True,
                  "pid": process.pid, "startupObservedSeconds": startup_observed,
                  "stableOfficialProcessObserved": True, "loopbackListenerVerified": False})
        else:
            phase = "WAITING_FOR_PUBLIC_DEBUG_PORT"
        while not startup_baseline and time.monotonic() < deadline:
            stop_source = poll_control()
            if stop_source is not None:
                phase = "STOP_REQUESTED_BEFORE_READY_BY_" + stop_source
                fail("CI_PROBE_CANCELLED_BEFORE_READY")
            returncode = process.poll()
            if returncode is not None:
                natural_exit = process.exit_metadata()
                fail("OFFICIAL_TEST_PROCESS_EXITED")
            rows = snapshot_processes()
            update_owned(rows, process.pid, app, owned)
            profile_budget(session)
            code, listeners = bounded_command(("/usr/sbin/lsof", "-nP", "-iTCP:" + str(port), "-sTCP:LISTEN", "-Fpn"), 32768)
            if code == 0:
                rows = snapshot_processes()
                update_owned(rows, process.pid, app, owned)
                if verify_listener(listeners, port, rows, owned):
                    break
            elif code != 1 or listeners.strip():
                fail("DEBUG_LISTENER_OBSERVATION_UNAVAILABLE")
            time.sleep(0.2)
        else:
            if not startup_baseline:
                fail("PUBLIC_REMOTE_DEBUGGING_PORT_NOT_ESTABLISHED")
        if not startup_baseline:
            emit({"type": "ready", "port": port, "pid": process.pid,
                  "signatureVerified": True, "profileIsolationVerified": False,
                  "freshCiProfileVerified": True, "profileMode": "FRESH_GITHUB_CI_USER_DEFAULT",
                  "disposableCiOnly": True,
                  "loopbackListenerVerified": True})
        phase = "BASELINE_CONTROL_WINDOW" if startup_baseline else "CDP_CONTROL_WINDOW"
        with selectors.DefaultSelector() as selector:
            selector.register(sys.stdin.buffer, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if startup_baseline:
                    baseline_process_rows(process, app, executable, owned)
                else:
                    returncode = process.poll()
                    if returncode is not None:
                        natural_exit = process.exit_metadata()
                        fail("OFFICIAL_TEST_PROCESS_EXITED")
                    update_owned(snapshot_processes(), process.pid, app, owned)
                profile_budget(session)
                if selector.select(0.2):
                    data = os.read(sys.stdin.fileno(), 4097)
                    phase = "STOP_REQUESTED_BY_" + parse_control_message(data)
                    break
            else:
                fail("CI_PROBE_LIFETIME_LIMIT")
    except ProbeError as error:
        failure = error.code
        launch_error = error.details
        if startup_baseline and process is not None:
            natural_exit = process.exit_metadata()
    except Exception:
        failure = "MAC_CI_PROBE_UNAVAILABLE"
    finally:
        if process is not None:
            try:
                clean = cleanup_owned(process, app, owned)
            except Exception:
                clean = False
            if not clean and not (startup_baseline and failure == "PROCESS_HANDOFF_UNRESOLVED"):
                failure = "TEST_PROCESS_CLEANUP_REQUIRES_REVIEW"
    emit({"type": "error" if failure else "finished", "code": failure or "OWNED_TEST_PROCESSES_STOPPED",
          "phase": phase, "startupMethod": "PUBLIC_NS_WORKSPACE", "processExit": natural_exit,
          "startupBaselineOnly": startup_baseline, "startupObservedSeconds": startup_observed,
          "cleanupVerified": clean, "launchServicesError": launch_error,
          "startupDiagnostics": {"observed": False, "codes": ["OFFICIAL_STDIO_NOT_OBSERVED_VIA_NS_WORKSPACE"],
                                 "rawTextExported": False,
                                 "interpretation": "PUBLIC_LAUNCHSERVICES_DOES_NOT_EXPOSE_APP_STDIO"}})
    return 2 if failure else 0


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        startup_baseline = len(args) == 3 and args[0] == "--startup-baseline"
        if startup_baseline:
            return run_probe(args[1], args[2], startup_baseline=True)
        if len(args) != 2 or args[0].startswith("--"):
            fail("USAGE_APP_AND_NEW_CI_SESSION_REQUIRED")
        return run_probe(*args)
    except ProbeError as error:
        emit({"type": "error", "code": error.code})
        return 2
    except Exception:
        emit({"type": "error", "code": "MAC_CI_PROBE_UNAVAILABLE"})
        return 2


if __name__ == "__main__":
    sys.exit(main())
