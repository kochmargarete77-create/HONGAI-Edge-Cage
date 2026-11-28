"""Pure synthetic lifecycle/predicate tests. Never starts an official client."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import mac_ci_probe as subject


class MacProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parent = Path(__file__).resolve().parent / "tmp"
        cls.parent.mkdir(exist_ok=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="mac-probe-fixture-", dir=self.parent)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def error(self, code, operation):
        with self.assertRaises(subject.ProbeError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_only_explicit_disposable_host_is_accepted(self):
        valid = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "macOS", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root)}
        subject.require_disposable_ci("darwin", valid)
        for key in ("GITHUB_ACTIONS", "RUNNER_OS", "RUNNER_ENVIRONMENT"):
            broken = {**valid, key: "wrong"}
            self.error("DISPOSABLE_GITHUB_HOSTED_MACOS_REQUIRED", lambda broken=broken: subject.require_disposable_ci("darwin", broken))
        self.error("DISPOSABLE_GITHUB_HOSTED_MACOS_REQUIRED", lambda: subject.require_disposable_ci("win32", valid))

    def test_new_session_must_be_inside_approved_runner_temp(self):
        session = subject.prepare_session(str(self.root / "new"), str(self.root))
        self.assertEqual({path.name for path in session.iterdir()}, {"temp"})
        self.error("NEW_ABSOLUTE_CI_SESSION_REQUIRED", lambda: subject.prepare_session(str(session), str(self.root)))
        self.error("CI_SESSION_DIRECTORY_NOT_APPROVED", lambda: subject.prepare_session(str(self.root.parent / "must-not-create"), str(self.root)))

    def test_signature_verifier_loads_both_exact_repository_layouts(self):
        for name in ("native-capability-audit", "environment-capabilities"):
            project = self.root / name
            (project / name).mkdir(parents=True)
            (project / name / "audit_macos_app.py").write_text("SYNTHETIC_MODULE_MARKER = 'fixture'\n", encoding="utf-8")
            module = subject.load_static_audit(project)
            self.assertIsNotNone(module)
            self.assertEqual(module.SYNTHETIC_MODULE_MARKER, "fixture")

    def test_missing_signature_verifier_never_falls_back_to_success(self):
        self.assertIsNone(subject.load_static_audit(self.root))
        with mock.patch.object(subject, "static_audit", None):
            self.error("STATIC_SIGNATURE_AUDIT_MODULE_UNAVAILABLE", lambda: subject.signed_executable("/approved/Claude.app"))

    def test_existing_default_state_blocks_before_launch(self):
        candidates = subject.default_profile_candidates(self.root)
        self.assertTrue(subject.default_profile_absent(candidates))
        candidates[0].mkdir(parents=True)
        self.assertFalse(subject.default_profile_absent(candidates))

    def test_unique_profile_endpoint_parses_without_exporting_url(self):
        (self.root / "DevToolsActivePort").write_text("12345\n/devtools/browser/synthetic-fixture\n", encoding="ascii")
        self.assertEqual(subject.read_endpoint(self.root), 12345)

    def test_endpoint_missing_is_not_success(self):
        self.assertIsNone(subject.read_endpoint(self.root))

    def test_endpoint_invalid_ports_or_remote_urls_are_rejected(self):
        for text in ("80\n/devtools/browser/a\n", "65536\n/devtools/browser/a\n", "12345\nws://example.test/\n", "12345\n/devtools/browser/a\nextra"):
            (self.root / "DevToolsActivePort").write_text(text, encoding="ascii")
            self.error("TEMP_PROFILE_ENDPOINT_INVALID", lambda: subject.read_endpoint(self.root))

    def test_endpoint_read_is_bounded(self):
        (self.root / "DevToolsActivePort").write_bytes(b"1" * 4097)
        self.error("TEMP_PROFILE_ENDPOINT_INVALID", lambda: subject.read_endpoint(self.root))

    def test_ps_parser_keeps_process_paths_in_memory_only(self):
        text = b"123 1 123 Sat Nov 28 10:01:02 2026 /approved/Claude.app/Contents/MacOS/Claude\n124 123 123 Sat Nov 28 10:01:03 2026 /approved/Claude Helper (Renderer)\n"
        rows = subject.parse_processes(text)
        self.assertEqual(rows[124]["parent"], 123)
        self.assertTrue(subject.has_claude_process(rows))
        self.assertEqual(rows[123]["start"], "Sat Nov 28 10:01:02 2026")

    def test_process_output_is_bounded(self):
        self.error("PROCESS_OBSERVATION_LIMIT", lambda: subject.parse_processes(b"x" * (subject.MAX_PROCESS_OUTPUT + 1)))

    def test_tracking_excludes_unrelated_remote_support(self):
        bundle = self.root / "Claude.app"
        rows = {123: {"parent": 1, "group": 123, "start": "s1", "command": str(bundle) + "/Contents/MacOS/Claude"},
                124: {"parent": 123, "group": 123, "start": "s2", "command": str(bundle) + "/helper"},
                999: {"parent": 1, "group": 999, "start": "s3", "command": "/Applications/ToDesk.app/helper"}}
        owned = {}
        subject.update_owned(rows, 123, bundle, owned)
        self.assertEqual(owned, {123: "s1", 124: "s2"})

    def test_same_bundle_or_process_group_without_owned_ancestry_is_not_authority(self):
        bundle = self.root / "Claude.app"
        rows = {123: {"parent": 1, "group": 1, "start": "s1", "command": str(bundle) + "/Contents/MacOS/Claude"},
                124: {"parent": 123, "group": 1, "start": "s2", "command": str(bundle) + "/helper"},
                998: {"parent": 1, "group": 123, "start": "foreign-group", "command": "/Applications/ToDesk.app/helper"},
                999: {"parent": 1, "group": 1, "start": "foreign-instance", "command": str(bundle) + "/helper"}}
        owned = {123: "s1"}
        subject.update_owned(rows, 123, bundle, owned)
        self.assertEqual(owned, {123: "s1", 124: "s2"})

    def test_reused_pid_does_not_authorize_cleanup(self):
        rows = {123: {"group": 123, "start": "new", "command": "/approved/Claude.app/helper"}}
        self.error("TEST_PROCESS_IDENTITY_CHANGED", lambda: subject.update_owned(rows, 123, Path("/approved/Claude.app"), {123: "old"}))

    def test_only_owned_ipv4_loopback_listener_is_accepted(self):
        rows = {123: {"start": "stamp"}}
        self.assertTrue(subject.verify_listener(b"p123\nn127.0.0.1:12345\n", 12345, rows, {123: "stamp"}))

    def test_external_or_ipv6_listener_is_rejected(self):
        for address in ("*:12345", "0.0.0.0:12345", "[::]:12345", "[::1]:12345", "192.0.2.1:12345"):
            self.error("DEBUG_LISTENER_NOT_EXCLUSIVELY_IPV4_LOOPBACK", lambda address=address: subject.verify_listener(("p123\nn" + address + "\n").encode(), 12345, {123: {"start": "s"}}, {123: "s"}))

    def test_foreign_pid_or_changed_identity_is_rejected(self):
        self.error("DEBUG_LISTENER_NOT_OWNED_BY_TEST", lambda: subject.verify_listener(b"p999\nn127.0.0.1:12345\n", 12345, {999: {"start": "s"}}, {}))
        self.error("DEBUG_LISTENER_NOT_OWNED_BY_TEST", lambda: subject.verify_listener(b"p123\nn127.0.0.1:12345\n", 12345, {123: {"start": "new"}}, {123: "old"}))

    def test_missing_listener_is_not_verified(self):
        self.assertFalse(subject.verify_listener(b"", 12345, {}, {}))

    def test_temp_data_budget_is_bounded(self):
        (self.root / "fixture").write_bytes(b"12")
        self.assertEqual(subject.profile_budget(self.root), 2)
        with mock.patch.object(subject, "MAX_PROFILE_BYTES", 1):
            self.error("TEST_SESSION_STORAGE_LIMIT", lambda: subject.profile_budget(self.root))
        with mock.patch.object(subject, "MAX_PROFILE_ENTRIES", 0):
            self.error("TEST_SESSION_ENTRY_LIMIT", lambda: subject.profile_budget(self.root))

    def test_cleanup_targets_only_recorded_test_processes(self):
        process = mock.Mock(pid=123)
        process.poll.return_value = None
        rows = {123: {"group": 123, "start": "s", "command": "/approved/Claude.app/Contents/MacOS/Claude"},
                999: {"group": 999, "start": "support", "command": "/Applications/ToDesk.app/helper"}}
        with mock.patch.object(subject.signal, "SIGKILL", 9, create=True), mock.patch.object(subject, "snapshot_processes", side_effect=[rows, {}]), mock.patch.object(subject.os, "kill") as kill:
            self.assertTrue(subject.cleanup_owned(process, Path("/approved/Claude.app"), {123: "s"}))
        self.assertEqual([call.args[0] for call in kill.call_args_list], [123])

    def test_unattributed_same_bundle_process_prevents_verified_cleanup_without_killing_it(self):
        process = mock.Mock(pid=123)
        bundle = self.root / "Claude.app"
        rows = {999: {"parent": 1, "group": 1, "start": "unattributed", "command": str(bundle) + "/helper"}}
        with mock.patch.object(subject.signal, "SIGKILL", 9, create=True), mock.patch.object(subject, "snapshot_processes", return_value=rows), mock.patch.object(subject.os, "kill") as kill:
            self.assertFalse(subject.cleanup_owned(process, bundle, {123: "gone"}))
        kill.assert_not_called()

    def test_local_machine_is_blocked_without_spawning_any_client(self):
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(subject.subprocess, "Popen") as start, contextlib.redirect_stdout(stream):
            result = subject.main(["/approved/Claude.app", "/approved/session"])
        self.assertEqual(result, 2)
        start.assert_not_called()
        report = json.loads(stream.getvalue())
        self.assertEqual(report, {"type": "error", "code": "DISPOSABLE_GITHUB_HOSTED_MACOS_REQUIRED"})

    def test_natural_exit_and_mac_signal_metadata_are_distinct(self):
        self.assertEqual(subject.process_exit_metadata(1), {"observed": True, "exitCode": 1, "signalNumber": None, "signalName": None})
        self.assertEqual(subject.process_exit_metadata(-5), {"observed": True, "exitCode": None, "signalNumber": 5, "signalName": "SIGTRAP"})
        self.assertEqual(subject.process_exit_metadata(-6)["signalName"], "SIGABRT")
        self.assertEqual(subject.process_exit_metadata(0)["exitCode"], 0)

    def test_cleanup_does_not_invent_natural_process_exit(self):
        value = subject.process_exit_metadata(None)
        self.assertFalse(value["observed"])
        self.assertIsNone(value["signalNumber"])
        self.error("PROCESS_EXIT_METADATA_INVALID", lambda: subject.process_exit_metadata("signal text"))

    def test_exact_argument_rejections_are_classified_without_raw_values(self):
        cases = ((b"error: unknown option '--user-data-dir=/SYNTHETIC/private'", "USER_DATA_DIR_ARGUMENT_REJECTED"),
                 (b"error: unrecognized arguments: --remote-debugging-port=0", "REMOTE_DEBUGGING_PORT_ARGUMENT_REJECTED"),
                 (b"invalid switch '--remote-debugging-address=127.0.0.1'", "REMOTE_DEBUGGING_ADDRESS_ARGUMENT_REJECTED"))
        for text, expected in cases:
            self.assertIn(expected, subject.classify_startup_output((text, b"")))

    def test_unknown_output_is_not_guessed_as_unsupported(self):
        self.assertEqual(subject.classify_startup_output((b"HOME=/SYNTHETIC/private remote-debugging-port requested", b"")), ["NO_KNOWN_STARTUP_PATTERN"])
        self.assertEqual(subject.classify_startup_output((b"", b"")), ["NO_STARTUP_OUTPUT_OBSERVED"])

    def test_missing_library_and_explicit_context_patterns_are_distinct(self):
        self.assertIn("DYNAMIC_LIBRARY_LOAD_FAILURE_REPORTED", subject.classify_startup_output((b"dyld[123]: Library not loaded: /SYNTHETIC/framework",)))
        self.assertIn("HOME_OR_TEMP_VARIABLE_FAILURE_REPORTED", subject.classify_startup_output((b"HOME is not set",)))
        self.assertIn("GUI_SESSION_FAILURE_REPORTED", subject.classify_startup_output((b"No GUI session available",)))
        self.assertIn("FILESYSTEM_PERMISSION_FAILURE_REPORTED", subject.classify_startup_output((b"EACCES: permission denied, open /SYNTHETIC",)))

    def test_output_projection_never_exports_raw_paths_urls_or_tokens(self):
        process = mock.Mock(stdout=io.BytesIO(b"error: unknown option --user-data-dir=/SYNTHETIC/private\n"),
                            stderr=io.BytesIO(b"https://example.test/?token=SYNTHETIC_TOKEN\n"))
        capture = subject.StartupDiagnostics(process)
        report = capture.project_and_clear()
        text = json.dumps(report)
        self.assertIn("USER_DATA_DIR_ARGUMENT_REJECTED", report["codes"])
        for forbidden in ("/SYNTHETIC/private", "https://", "SYNTHETIC_TOKEN", "example.test"):
            self.assertNotIn(forbidden, text)
        self.assertFalse(report["rawTextExported"])
        self.assertTrue(report["pipesReachedEOF"])
        self.assertTrue(all(len(value) == 0 for value in capture.buffers.values()))

    def test_combined_capture_is_limited_to_sixteen_kib(self):
        process = mock.Mock(stdout=io.BytesIO(b"x" * 12000), stderr=io.BytesIO(b"y" * 12000))
        report = subject.StartupDiagnostics(process).project_and_clear()
        self.assertEqual(report["capturedBytes"], subject.MAX_STARTUP_CAPTURE)
        self.assertEqual(report["stdoutBytesObserved"] + report["stderrBytesObserved"], 24000)
        self.assertTrue(report["captureTruncated"])
        self.assertFalse(report["observedLimitReached"])

    def test_observation_budget_is_not_an_unbounded_log_drain(self):
        process = mock.Mock(stdout=io.BytesIO(b"x" * (subject.MAX_STARTUP_OBSERVED + 4096)), stderr=io.BytesIO(b""))
        capture = subject.StartupDiagnostics(process)
        for worker in capture.threads:
            worker.join(timeout=1)
        self.error("STARTUP_DIAGNOSTIC_OBSERVATION_LIMIT", capture.check_limit)
        report = capture.project_and_clear()
        self.assertTrue(report["observedLimitReached"])
        self.assertLessEqual(report["capturedBytes"], subject.MAX_STARTUP_CAPTURE)

    def test_workspace_handoff_checks_real_pid_path_claim_and_launch_time(self):
        record = {"type": "launched", "pid": 321, "executableMatches": True,
                  "bundleMatches": True, "launchEpochMillis": 1000000}
        self.assertEqual(subject.parse_workspace_handoff(json.dumps(record).encode(), 1000000, 1000100)["pid"], 321)
        for key, value in (("pid", 1), ("pid", True), ("executableMatches", False),
                           ("bundleMatches", False), ("launchEpochMillis", 1), ("launchEpochMillis", 2000000)):
            broken = {**record, key: value}
            self.error("WORKSPACE_HANDOFF_IDENTITY_NOT_VERIFIED", lambda broken=broken: subject.parse_workspace_handoff(json.dumps(broken).encode(), 1000000, 1000100))

    def test_workspace_handoff_never_promotes_request_error(self):
        record = {"type": "error", "code": "LAUNCHSERVICES_REQUEST_FAILED", "nativeErrorCode": -10810}
        self.error("LAUNCHSERVICES_REQUEST_FAILED", lambda: subject.parse_workspace_handoff(json.dumps(record).encode(), 1000000, 1000100))

    def test_workspace_error_keeps_only_numeric_public_error_metadata(self):
        record = {"type": "error", "code": "LAUNCHSERVICES_REQUEST_FAILED", "nativeErrorCode": -10810,
                  "nativeErrorDomain": "NSOSSTATUS", "rawText": "/SYNTHETIC/private https://example.test/token"}
        with self.assertRaises(subject.ProbeError) as caught:
            subject.parse_workspace_handoff(json.dumps(record).encode(), 1000000, 1000100)
        self.assertEqual(caught.exception.details, {"nativeErrorCode": -10810, "nativeErrorDomain": "NSOSSTATUS"})
        self.assertNotIn("SYNTHETIC", json.dumps(caught.exception.details))

    def test_workspace_application_uses_callback_pid_not_broker_pid(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        record = {"type": "launched", "pid": 321, "executableMatches": True,
                  "bundleMatches": True, "launchEpochMillis": 1000000}
        rows = {321: {"start": "stamp", "command": str(executable)}}
        with mock.patch.object(subject.time, "time", return_value=1000), mock.patch.object(subject, "require_unused_debug_port") as unused, mock.patch.object(subject, "bounded_command", return_value=(0, json.dumps(record).encode())) as invoke, mock.patch.object(subject, "snapshot_processes", return_value=rows):
            result = subject.launch_workspace_application(self.root / "broker", app, executable, self.root, self.root, 54321)
        self.assertEqual(result.pid, 321)
        self.assertEqual(result.stamp, "stamp")
        unused.assert_called_once_with(54321)
        self.assertEqual(invoke.call_args.args[0][3], "54321")
        self.assertNotIn(str(self.root / "profile"), invoke.call_args.args[0])

    def test_workspace_callback_success_without_actual_pid_is_rejected(self):
        record = {"type": "launched", "pid": 321, "executableMatches": True,
                  "bundleMatches": True, "launchEpochMillis": 1000000}
        with mock.patch.object(subject.time, "time", return_value=1000), mock.patch.object(subject, "require_unused_debug_port"), mock.patch.object(subject, "bounded_command", return_value=(0, json.dumps(record).encode())), mock.patch.object(subject, "snapshot_processes", return_value={}):
            self.error("WORKSPACE_APPLICATION_PID_NOT_VERIFIED", lambda: subject.launch_workspace_application(self.root / "broker", self.root / "Claude.app", self.root / "Claude.app/Contents/MacOS/Claude", self.root, self.root, 54321))

    def test_workspace_process_termination_does_not_invent_exit_status(self):
        process = subject.WorkspaceApplication(321, "stamp")
        with mock.patch.object(subject, "snapshot_processes", return_value={}):
            self.assertIsNotNone(process.poll())
        evidence = process.exit_metadata()
        self.assertTrue(evidence["terminationObserved"])
        self.assertFalse(evidence["observed"])
        self.assertIsNone(evidence["exitCode"])
        self.assertIsNone(evidence["signalNumber"])

    def test_workspace_compile_only_signs_its_own_new_broker(self):
        session = subject.prepare_session(str(self.root / "session"), str(self.root))
        commands = []
        def fake_run(arguments, **options):
            commands.append(arguments)
            if arguments[0] == "/usr/bin/clang":
                Path(arguments[-1]).write_bytes(b"synthetic fixture, never executed")
            return SimpleNamespace(returncode=0)
        with mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.subprocess, "run", side_effect=fake_run):
            result = subject.compile_workspace_broker(session, self.root)
        self.assertEqual(result, session / "mac-launch-workspace")
        self.assertEqual(len(commands), 3)
        self.assertTrue(all(command[-1] == str(result) for command in commands[1:]))
        self.assertTrue(all("Claude.app" not in item for command in commands[1:] for item in command))

    def test_stop_and_eof_control_are_valid_before_ready(self):
        self.assertEqual(subject.parse_control_message(b""), "EOF")
        for value in (b"stop\n", b'{"action":"stop"}\n', b'{"type":"stop"}'):
            self.assertEqual(subject.parse_control_message(value), "CONTROL")
        self.error("PROBE_CONTROL_MESSAGE_NOT_ALLOWED", lambda: subject.parse_control_message(b"arbitrary command"))

    def test_cancellation_before_ready_does_not_start_any_app(self):
        for source in ("EOF", "CONTROL"):
            with mock.patch.object(subject, "require_disposable_ci"), mock.patch.object(subject, "poll_control", return_value=source), mock.patch.object(subject.subprocess, "Popen") as start:
                self.error("CI_PROBE_CANCELLED_BEFORE_READY", lambda: subject.run_probe("/approved/Claude.app", str(self.root / "new")))
                start.assert_not_called()

    def test_nonblocking_control_poll_does_not_read_without_event(self):
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = []
        with mock.patch.object(subject.selectors, "DefaultSelector", return_value=selector), mock.patch.object(subject.os, "read") as read:
            self.assertIsNone(subject.poll_control())
            read.assert_not_called()

    def test_debug_port_requires_fresh_high_port_and_no_prior_listener(self):
        with mock.patch.object(subject, "bounded_command", return_value=(1, b"")):
            subject.require_unused_debug_port(54321)
            for port in (0, 80, 49151, 65536, True, "54321"):
                self.error("RANDOM_HIGH_DEBUG_PORT_REQUIRED", lambda port=port: subject.require_unused_debug_port(port))
        with mock.patch.object(subject, "bounded_command", return_value=(0, b"p999\nn127.0.0.1:54321\n")):
            self.error("DEBUG_PORT_ALREADY_LISTENING", lambda: subject.require_unused_debug_port(54321))
        for result in ((2, b""), (0, b""), (1, b"p999")):
            with mock.patch.object(subject, "bounded_command", return_value=result):
                self.error("DEBUG_PORT_PRECHECK_UNAVAILABLE", lambda: subject.require_unused_debug_port(54321))

    def test_random_port_selection_binds_only_loopback_without_connecting(self):
        reservation = mock.MagicMock()
        reservation.__enter__.return_value = reservation
        with mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.secrets, "randbelow", return_value=100), mock.patch.object(subject.socket, "socket", return_value=reservation), mock.patch.object(subject, "require_unused_debug_port") as unused:
            port = subject.select_unused_debug_port()
        self.assertEqual(port, 49252)
        reservation.bind.assert_called_once_with(("127.0.0.1", 49252))
        reservation.connect.assert_not_called()
        unused.assert_called_once_with(49252)

    def test_busy_random_ports_cannot_fall_back_to_fixed_or_live_listener(self):
        reservation = mock.MagicMock()
        reservation.__enter__.return_value = reservation
        reservation.bind.side_effect = OSError("synthetic fixture")
        with mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.socket, "socket", return_value=reservation):
            self.error("UNUSED_RANDOM_HIGH_DEBUG_PORT_NOT_FOUND", subject.select_unused_debug_port)
        self.assertEqual(reservation.bind.call_count, 16)

    def test_multiple_owned_loopback_listeners_are_not_unique(self):
        self.error("MULTIPLE_DEBUG_LISTENERS_REFUSE_TEST", lambda: subject.verify_listener(
            b"p123\nn127.0.0.1:54321\nn127.0.0.1:54321\n", 54321, {123: {"start": "s"}}, {123: "s"}))

    def test_workspace_source_requests_only_documented_fixed_port_flag(self):
        source = Path(subject.__file__).with_name("mac_launch_workspace.m").read_text(encoding="utf-8")
        self.assertIn('@"--remote-debugging-port="', source)
        self.assertNotIn("--user-data-dir", source)
        self.assertNotIn("--remote-debugging-address", source)
        self.assertNotIn("--remote-debugging-port=0", source)

    def test_fresh_default_profile_creation_is_allowed_without_profile_content_reads(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        application = mock.Mock(pid=321, stamp="s")
        application.poll.return_value = None
        rows = {321: {"start": "s", "group": 321, "parent": 1, "command": str(executable)}}
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = [True]
        checks = []
        def absent(candidates):
            checks.append(True)
            return True
        def launch(*args):
            candidates = subject.default_profile_candidates(self.root)
            candidates[0].mkdir(parents=True)
            (candidates[0] / "fixture-do-not-read").write_text("SYNTHETIC_NOT_ACCOUNT_DATA", encoding="utf-8")
            return application
        stream = io.StringIO()
        with mock.patch.object(subject, "require_disposable_ci"), mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.Path, "home", return_value=self.root), mock.patch.object(subject, "default_profile_absent", side_effect=absent), mock.patch.object(subject, "snapshot_processes", side_effect=[{}, {}, rows, rows, rows]), mock.patch.object(subject, "signed_executable", return_value=(app, executable)), mock.patch.object(subject, "compile_workspace_broker", return_value=self.root / "broker"), mock.patch.object(subject, "select_unused_debug_port", return_value=54321), mock.patch.object(subject, "launch_workspace_application", side_effect=launch), mock.patch.object(subject, "bounded_command", return_value=(0, b"p321\nn127.0.0.1:54321\n")), mock.patch.object(subject, "read_endpoint", side_effect=AssertionError("default profile contents must not be read")), mock.patch.object(subject.selectors, "DefaultSelector", return_value=selector), mock.patch.object(subject.os, "read", return_value=b"stop\n"), mock.patch.object(subject, "cleanup_owned", return_value=True), mock.patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}), contextlib.redirect_stdout(stream):
            self.assertEqual(subject.run_probe(str(app), str(self.root / "session")), 0)
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        ready = records[0]
        self.assertEqual(ready["type"], "ready")
        self.assertFalse(ready["profileIsolationVerified"])
        self.assertTrue(ready["freshCiProfileVerified"])
        self.assertTrue(ready["disposableCiOnly"])
        self.assertEqual(ready["profileMode"], "FRESH_GITHUB_CI_USER_DEFAULT")
        self.assertEqual(len(checks), 2)  # Before startup and immediately before activation only.
        self.assertEqual(records[1]["type"], "finished")

    def test_baseline_cli_is_explicit_and_does_not_change_default_invocation(self):
        with mock.patch.object(subject, "run_probe", return_value=0) as run:
            self.assertEqual(subject.main(["--startup-baseline", "/approved/Claude.app", "/approved/session"]), 0)
            run.assert_called_once_with("/approved/Claude.app", "/approved/session", startup_baseline=True)
        with mock.patch.object(subject, "run_probe", return_value=0) as run:
            self.assertEqual(subject.main(["/approved/Claude.app", "/approved/session"]), 0)
            run.assert_called_once_with("/approved/Claude.app", "/approved/session")

    def test_baseline_broker_request_has_no_debug_port_precheck(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        record = {"type": "launched", "pid": 321, "executableMatches": True,
                  "bundleMatches": True, "launchEpochMillis": 1000000}
        with mock.patch.object(subject.time, "time", return_value=1000), mock.patch.object(subject, "require_unused_debug_port", side_effect=AssertionError("no baseline port")), mock.patch.object(subject, "bounded_command", return_value=(0, json.dumps(record).encode())) as invoke, mock.patch.object(subject, "snapshot_processes", return_value={321: {"start": "s", "command": str(executable)}}):
            result = subject.launch_workspace_application(self.root / "broker", app, executable, self.root, self.root, None, startup_baseline=True)
        self.assertEqual(result.pid, 321)
        self.assertEqual(invoke.call_args.args[0][3], "STARTUP_BASELINE")
        self.assertNotIn("remote-debugging", " ".join(invoke.call_args.args[0]))
        self.error("BASELINE_MUST_NOT_REQUEST_DEBUG_PORT", lambda: subject.launch_workspace_application(self.root / "broker", app, executable, self.root, self.root, 54321, startup_baseline=True))
        source = Path(subject.__file__).with_name("mac_launch_workspace.m").read_text(encoding="utf-8")
        self.assertIn("configuration.arguments = startupBaseline ? @[]", source)

    def test_baseline_requires_thirty_monotonic_seconds_and_no_listener_or_profile_reads(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        process = mock.Mock(pid=321, stamp="s")
        process.poll.return_value = None
        rows = {321: {"parent": 1, "start": "s", "command": str(executable)}}
        clock = [0.0]
        def sleep(seconds):
            clock[0] += seconds
        owned = {321: "s"}
        with mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.time, "monotonic", side_effect=lambda: clock[0]), mock.patch.object(subject.time, "sleep", side_effect=sleep), mock.patch.object(subject, "snapshot_processes", return_value=rows), mock.patch.object(subject, "profile_budget", return_value=0), mock.patch.object(subject, "bounded_command", side_effect=AssertionError("no baseline lsof/CDP")), mock.patch.object(subject, "read_endpoint", side_effect=AssertionError("no profile read")):
            observed = subject.observe_startup_baseline(process, app, executable, self.root, owned)
        self.assertEqual(observed, 30)
        self.assertGreaterEqual(clock[0], 30)
        self.assertGreater(process.poll.call_count, 1)

    def test_baseline_early_root_exit_does_not_claim_thirty_seconds(self):
        process = mock.Mock(pid=321)
        process.poll.return_value = 1
        with mock.patch.object(subject, "snapshot_processes", return_value={}), mock.patch.object(subject, "poll_control", return_value=None):
            self.error("OFFICIAL_BASELINE_PROCESS_EXITED", lambda: subject.observe_startup_baseline(process, self.root / "Claude.app", self.root / "Claude.app/Contents/MacOS/Claude", self.root, {321: "s"}))

    def test_baseline_unknown_new_main_pid_is_unresolved_and_not_owned(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        process = mock.Mock(pid=321)
        process.poll.return_value = 1
        rows = {999: {"parent": 1, "start": "new", "command": str(executable)}}
        owned = {321: "gone"}
        with mock.patch.object(subject, "snapshot_processes", return_value=rows), mock.patch.object(subject.os, "kill") as kill:
            self.error("PROCESS_HANDOFF_UNRESOLVED", lambda: subject.baseline_process_rows(process, app, executable, owned))
        self.assertEqual(owned, {321: "gone"})
        kill.assert_not_called()

    def test_baseline_cancelled_before_thirty_seconds_never_returns_ready(self):
        with mock.patch.object(subject, "poll_control", return_value="EOF"):
            self.error("CI_PROBE_CANCELLED_BEFORE_READY", lambda: subject.observe_startup_baseline(mock.Mock(), self.root / "Claude.app", self.root / "Claude.app/Contents/MacOS/Claude", self.root, {}))

    def test_baseline_handoff_error_keeps_termination_evidence_when_cleanup_unresolved(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        application = mock.Mock(pid=321, stamp="s")
        exit_evidence = {"observed": False, "exitCode": None, "signalNumber": None, "signalName": None,
                         "terminationObserved": True, "exitStatusSource": "NSWORKSPACE_PID_LIVENESS_NO_EXIT_STATUS"}
        application.exit_metadata.return_value = exit_evidence
        stream = io.StringIO()
        with mock.patch.object(subject, "require_disposable_ci"), mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.Path, "home", return_value=self.root), mock.patch.object(subject, "default_profile_absent", return_value=True), mock.patch.object(subject, "snapshot_processes", return_value={}), mock.patch.object(subject, "signed_executable", return_value=(app, executable)), mock.patch.object(subject, "compile_workspace_broker", return_value=self.root / "broker"), mock.patch.object(subject, "launch_workspace_application", return_value=application), mock.patch.object(subject, "observe_startup_baseline", side_effect=subject.ProbeError("PROCESS_HANDOFF_UNRESOLVED")), mock.patch.object(subject, "cleanup_owned", return_value=False), mock.patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}), contextlib.redirect_stdout(stream):
            self.assertEqual(subject.run_probe(str(app), str(self.root / "session"), startup_baseline=True), 2)
        ending = json.loads(stream.getvalue())
        self.assertEqual(ending["type"], "error")
        self.assertEqual(ending["code"], "PROCESS_HANDOFF_UNRESOLVED")
        self.assertFalse(ending["cleanupVerified"])
        self.assertEqual(ending["processExit"], exit_evidence)
        self.assertEqual(ending["startupObservedSeconds"], 0)

    def test_baseline_ready_has_no_port_and_waits_for_stop_with_precise_cleanup(self):
        app = self.root / "Claude.app"
        executable = app / "Contents/MacOS/Claude"
        application = mock.Mock(pid=321, stamp="s")
        application.poll.return_value = None
        rows = {321: {"start": "s", "parent": 1, "command": str(executable)}}
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = [True]
        stream = io.StringIO()
        with mock.patch.object(subject, "require_disposable_ci"), mock.patch.object(subject, "poll_control", return_value=None), mock.patch.object(subject.Path, "home", return_value=self.root), mock.patch.object(subject, "default_profile_absent", return_value=True), mock.patch.object(subject, "snapshot_processes", side_effect=[{}, {}, rows]), mock.patch.object(subject, "signed_executable", return_value=(app, executable)), mock.patch.object(subject, "compile_workspace_broker", return_value=self.root / "broker"), mock.patch.object(subject, "select_unused_debug_port", side_effect=AssertionError("baseline must not allocate port")), mock.patch.object(subject, "launch_workspace_application", return_value=application) as launch, mock.patch.object(subject, "observe_startup_baseline", return_value=30), mock.patch.object(subject, "bounded_command", side_effect=AssertionError("baseline must not call lsof/CDP")), mock.patch.object(subject.selectors, "DefaultSelector", return_value=selector), mock.patch.object(subject.os, "read", return_value=b"stop\n"), mock.patch.object(subject, "cleanup_owned", return_value=True) as cleanup, mock.patch.dict(os.environ, {"RUNNER_TEMP": str(self.root)}), contextlib.redirect_stdout(stream):
            self.assertEqual(subject.run_probe(str(app), str(self.root / "session"), startup_baseline=True), 0)
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        ready, ending = records
        self.assertEqual(ready, {"type": "ready", "startupBaselineOnly": True, "signatureVerified": True,
                                "pid": 321, "startupObservedSeconds": 30, "stableOfficialProcessObserved": True,
                                "loopbackListenerVerified": False})
        self.assertNotIn("port", ready)
        self.assertEqual(ending["phase"], "STOP_REQUESTED_BY_CONTROL")
        self.assertTrue(ending["cleanupVerified"])
        self.assertTrue(ending["startupBaselineOnly"])
        self.assertEqual(ending["startupObservedSeconds"], 30)
        self.assertEqual(launch.call_args.kwargs, {"startup_baseline": True})
        cleanup.assert_called_once_with(application, app, {321: "s"})


if __name__ == "__main__":
    unittest.main()
