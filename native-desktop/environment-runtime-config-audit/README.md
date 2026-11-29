# Factory runtime configuration audit

This CI-only static inspection answers where a signed factory package contains
known developer configuration literals. It neither executes nor extracts its JS,
changes its signature, launches Claude, reads a profile, or assumes that nearby
strings prove a configuration path is used at runtime.

The ASAR decoder follows the public [Electron ASAR format](https://github.com/electron/asar#format)
and [Electron's reader](https://github.com/electron/electron/blob/main/shell/common/asar/archive.cc).
Only known marker positions, known config labels/API names, and environment-key
names are exported. No raw source fragments or environment values are exported.
Unpacked files and archive links are not followed; limits/exclusions are explicit.

The factory Mac package is hash pinned, archive-preflighted, and deep/strict
vendor-signature verified before and after inspection. The entry refuses a local
or customer machine and only accepts an app under the disposable CI temp root.
Pure fixtures do not invoke codesign or any official application.

`python3 -m unittest discover -s . -p 'test_*.py' -v`

`python3 audit_asar_config.py --app "$RUNNER_TEMP/.../Claude.app"`

All findings remain `STATIC_LITERAL_PROXIMITY_NOT_CALL_GRAPH_OR_RUNTIME_CONFIG_USE`.
This is evidence for designing the next real runtime test, not native model
consumption or full environment acceptance.
