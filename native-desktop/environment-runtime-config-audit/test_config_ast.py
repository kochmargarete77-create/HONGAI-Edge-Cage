"""Own small JS fixtures only; no installed app or factory source is read."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import time
import unittest
from unittest import mock

import trace_asar_config_ast as trace


@contextlib.contextmanager
def own_fixture_directory():
    base = Path(__file__).resolve().parent / "tmp"
    base.mkdir(exist_ok=True)
    if base.is_symlink() or base.resolve(strict=True) != base or (os.name == "nt" and base.drive.upper() == "C:"):
        raise RuntimeError("project fixture base required")
    root = Path(tempfile.mkdtemp(prefix="ast-fixture-", dir=base))
    identity = root.lstat()
    try:
        yield root
    finally:
        current = root.lstat()
        if (root.parent != base or root.resolve(strict=True) != root or root.is_symlink()
                or not root.is_dir() or getattr(current, "st_file_attributes", 0) & 0x400
                or (identity.st_dev, identity.st_ino) != (current.st_dev, current.st_ino)):
            raise RuntimeError("refusing changed fixture cleanup target")
        shutil.rmtree(root)


def archive_fixture(files, data=b""):
    raw = json.dumps({"files": files}, separators=(",", ":")).encode()
    padded = raw + b"\0" * ((-len(raw)) % 4)
    header = struct.pack("<II", 4 + len(padded), len(raw)) + padded
    return struct.pack("<II", 4, len(header)) + header + data


class ASTProjectionFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = Path(__file__).resolve().parent / "tmp"
        base.mkdir(exist_ok=True)
        configured = os.environ.get("HONGAI_AST_PARSER_CACHE")
        cls.parser = trace.ensure_parser(Path(configured) if configured else base / "acorn-8.15.0-pinned")

    def analyze(self, source):
        return trace.analyze_bytes(source.encode(), "fixture", self.parser, time.monotonic() + 15, heap=192)

    def test_paths_bindings_guards_and_menu_are_real_ast_relations(self):
        source = '''import {app as a} from "electron"; import p from "node:path";
const base=()=>p.join(a.getPath("appData"),"Claude-Data");
a.setPath("userData",process.env.CLAUDE_USER_DATA_DIR||base());
function read(){return JSON.parse(fs.readFileSync(p.join(a.getPath("userData"),"developer_settings.json"),"utf8"));}
const value=read(); if(value.allowDevTools) target.webContents.openDevTools();
const menu={accelerator:"CommandOrControl+Alt+Shift+I",enabled:value.allowDevTools,click:()=>target.webContents.toggleDevTools()};'''
        result = self.analyze(source)
        self.assertEqual(result["status"], "STATIC_AST_RELATIONSHIPS_OBSERVED")
        methods = [x["method"] for x in result["apiCalls"]]
        self.assertIn("setPath", methods)
        self.assertGreaterEqual(methods.count("getPath"), 2)
        self.assertTrue(any(x["guards"] for x in result["apiCalls"] if x["method"] == "openDevTools"))
        self.assertTrue(any(x["returns"] for x in result["functionFacts"]))
        self.assertTrue(result["bindingFacts"])
        self.assertTrue(result["moduleLinks"])
        self.assertTrue(any(x["menu"] for x in result["sites"]))
        self.assertIn("KnownShortcut", json.dumps(result))
        self.assertEqual(result["offsetUnit"], "UTF16_CODE_UNIT_NOT_BYTE_OFFSET")
        self.assertFalse(result["configurationPathConfirmedByExecution"])
        self.assertFalse(result["nativeModelConsumed"])

    def test_source_never_executes_and_unrecognized_strings_are_not_exported(self):
        source = '''process.stdout.write("DO_NOT_RUN_VENDOR");
const HighlyPrivateIdentifier="token_test_12345_private";
const v=fs.readFileSync(path.join(app.getPath("userData"),"developer_settings.json"),HighlyPrivateIdentifier);
const other=fs.readFileSync(path.join("/private/sensitive/customer", "developer_settings.json"),"https://fake-user:fake-password@example.invalid/");
throw new Error("DO_NOT_EXECUTE_THIS");'''
        result = self.analyze(source)
        text = json.dumps(result)
        for secret in ("DO_NOT_RUN_VENDOR", "HighlyPrivateIdentifier", "token_test_12345_private",
                       "/private/sensitive/customer", "fake-user", "fake-password", "DO_NOT_EXECUTE_THIS"):
            self.assertNotIn(secret, text)
        self.assertIn(hashlib.sha256(b"token_test_12345_private").hexdigest(), text)
        self.assertFalse(result["vendorJavaScriptExportedOrExecuted"])
        self.assertFalse(result["unknownStringsExported"])

    def test_comments_do_not_create_calls_and_schema_definition_is_not_a_read(self):
        result = self.analyze('''// app.getPath("userData"); allowDevTools
const schema={allowDevTools:true}; const unused="developer_settings.json";''')
        self.assertEqual(result["apiCalls"], [])
        self.assertTrue(any(s["syntaxContext"] == "Property" for s in result["sites"] if s["marker"] == "allowDevTools"))
        self.assertFalse(result["configurationPathConfirmedByExecution"])

    def test_shadowed_bindings_do_not_merge_and_writes_are_not_order_proof(self):
        result = self.analyze('''function one(){let x={allowDevTools:false};x={allowDevTools:true};return x.allowDevTools;}
function two(){const x={allowDevTools:false};return x.allowDevTools;}''')
        rows = [r for r in result["bindingFacts"] if r["nameSHA256"] == hashlib.sha256(b"x").hexdigest()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r["id"] for r in rows}), 2)
        self.assertTrue(any(r["multipleDefinitions"] for r in rows))
        self.assertTrue(all(r["controlFlowOrderProven"] is False for r in rows))

    def test_loop_let_binding_is_distinct_from_outer_binding(self):
        result = self.analyze('''const x={allowDevTools:false};
for(let x={allowDevTools:true};x.allowDevTools;){x.allowDevTools;break;}
x.allowDevTools;''')
        rows = [r for r in result["bindingFacts"] if r["nameSHA256"] == hashlib.sha256(b"x").hexdigest()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r["id"] for r in rows}), 2)

    def test_invalid_syntax_does_not_echo_input(self):
        with self.assertRaisesRegex(trace.TraceError, "^AST_SYNTAX_NOT_PARSED$"):
            self.analyze('const DO_NOT_ECHO_PRIVATE = ; "developer_settings.json";')

    def test_fixture_limit_and_unknown_entry_are_rejected(self):
        with self.assertRaisesRegex(trace.TraceError, "^AST_INPUT_LIMIT$"):
            self.analyze(" " * (64 * 1024 + 1))
        with self.assertRaisesRegex(trace.TraceError, "^AST_ENTRY_NOT_ALLOWED$"):
            trace.analyze_bytes(b"", "not-approved-entry.js", self.parser, time.monotonic() + 5)

    def test_unpinned_parser_cannot_run(self):
        with own_fixture_directory() as root:
            fake = root / "acorn.mjs"
            fake.write_text('process.stdout.write("UNTRUSTED_PARSER_EXECUTED")', encoding="utf-8")
            with self.assertRaisesRegex(trace.TraceError, "^AST_PARSER_NOT_PINNED$"):
                trace.analyze_bytes(b'"developer_settings.json"', "fixture", fake, time.monotonic() + 5, heap=192)

    def test_preload_environment_is_removed(self):
        with mock.patch.dict(os.environ, {"NODE_OPTIONS": "--require=/not-a-real-preload", "NODE_PATH": "/private/not-used"}):
            result = self.analyze('const value="developer_settings.json";')
        self.assertEqual(result["status"], "STATIC_AST_RELATIONSHIPS_OBSERVED")


class DispatcherGuards(unittest.TestCase):
    def test_local_customer_app_is_refused_before_any_app_read(self):
        with mock.patch.object(trace.sys, "platform", "win32"):
            with self.assertRaisesRegex(trace.TraceError, "^AST_DISPOSABLE_MAC_CI_ONLY$"):
                trace.official_ast_audit("/does-not-exist/Claude.app", "/does-not-exist/cache")

    def test_bad_sri_never_opens_tar(self):
        with mock.patch.object(trace.tarfile, "open", side_effect=AssertionError("must not open")):
            with self.assertRaisesRegex(trace.TraceError, "^AST_DEPENDENCY_SRI_MISMATCH$"):
                trace.parser_members(b"not-the-pinned-package")

    def test_cache_unknown_content_is_never_overwritten(self):
        with own_fixture_directory() as root:
            cache = root / "cache"
            cache.mkdir()
            marker = cache / "customer-marker.txt"
            marker.write_text("untouched", encoding="utf-8")
            with mock.patch.object(trace, "_fetch_parser", side_effect=AssertionError("must not download")):
                with self.assertRaisesRegex(trace.TraceError, "^AST_PARSER_CACHE_UNKNOWN_CONTENTS$"):
                    trace.ensure_parser(cache)
            self.assertEqual(marker.read_text(), "untouched")

    def test_bounded_selected_archive_entries_and_hash_pin(self):
        body = b'"developer_settings.json";'
        raw = archive_fixture({"a.js": {"size": len(body), "offset": "0"}}, body)
        chosen, skipped, header = trace.selected_entries(io.BytesIO(raw), len(raw), time.monotonic() + 5,
                                                       hashlib.sha256(raw).hexdigest(), {"a.js": len(body)})
        self.assertEqual(chosen[0][0], "a.js")
        self.assertEqual(skipped, 0)
        self.assertEqual(len(header), 64)
        with self.assertRaisesRegex(trace.TraceError, "^AST_FACTORY_ARCHIVE_HASH_MISMATCH$"):
            trace.selected_entries(io.BytesIO(raw), len(raw), time.monotonic() + 5, "0" * 64, {"a.js": len(body)})
        with self.assertRaisesRegex(trace.TraceError, "^AST_FACTORY_ENTRY_SIZE_MISMATCH$"):
            trace.selected_entries(io.BytesIO(raw), len(raw), time.monotonic() + 5,
                                   hashlib.sha256(raw).hexdigest(), {"a.js": len(body) + 1})


if __name__ == "__main__":
    unittest.main()
