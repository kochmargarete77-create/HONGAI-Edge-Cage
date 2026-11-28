# Official MCPB schema provenance

The unmodified `mcpb-manifest-v0.3.schema.json` and `LICENSE.mcpb` are mirrored
from the official Model Context Protocol MCPB project, retrieved 2026-11-28:

- https://github.com/modelcontextprotocol/mcpb
- https://raw.githubusercontent.com/modelcontextprotocol/mcpb/main/schemas/mcpb-manifest-v0.3.schema.json
- https://raw.githubusercontent.com/modelcontextprotocol/mcpb/main/LICENSE
- https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md

Manifest format 0.3 supports the binary/file/directory fields used here. The
builder records the exact embedded schema SHA-256 in every packaging receipt.
It does not require network access during construction. Later upstream schema
changes do not silently alter the embedded validation contract.

Official client installation and supported scope:
https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop

Required configuration and argument substitution implementation reviewed:
https://github.com/modelcontextprotocol/mcpb/blob/main/src/shared/config.ts

The native Go program's complete runtime/standard-library BSD license is
mirrored separately at `../LICENSE.Go-BSD` from this checkout's
`tools/go/LICENSE`; it is embedded as `LICENSE.Go-BSD.txt` in every MCPB.
