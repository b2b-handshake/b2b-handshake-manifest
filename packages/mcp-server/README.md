# @b2b-handshake-manifest/mcp

[Español](README.es.md)

Lightweight MCP server (stdio, JSON-RPC 2.0, zero dependencies) to operate the B2B-HM v0.2 protocol from any MCP client (Claude, Cursor, OpenCode, Windsurf…): domain discovery across the Level 0/1/2 adoption ladder, cryptographic verification against DNS TXT, prospect-fit checks against declared `needs`, and two-step co-signed handshake receipts.

The package is **self-contained**: the protocol core is vendored at `lib/core.js` (kept in sync from the monorepo by `scripts/sync-core.mjs` on `prepack`; do not edit it by hand — edit `tools/lib/core.js` in the monorepo instead).

## Tools

| Tool | What it does |
|---|---|
| `verify_b2b_domain` | `discoverManifest` (Level 1 `/.well-known/` → Level 2 `manifest_url` in DNS TXT → Level 0 `<link>`/embedded `<script>`), validates the Ed25519 signature + DNS TXT when applicable, and audits `/.well-known/b2b-handshakes.json` with anti-Sybil metrics. |
| `check_prospect_fit` | Compares an offer against the target domain's open `needs`, respecting `allowed_intents` and `rejection_cooldown_days` (30 days by default). |
| `create_handshake_request` | Creates and signs a `HandshakeRequest` (Step 1) and returns the send-ready package (JSON + agent prompt + `#accept=` link). |
| `accept_handshake_request` | Verifies an incoming request against the initiator's DNS and co-signs it (Step 2) **only with `userConfirmed=true`** (anti-prompt-injection guardrail: the host must ask the user first). Without confirmation it returns a preview and signs nothing. |

## Quick start (npx)

No clone needed — any MCP client can launch the server with `npx -y @b2b-handshake-manifest/mcp`. `B2B_HM_PRIVATE_KEY_PATH` is **optional**: only `create_handshake_request` / `accept_handshake_request` need it; `verify_b2b_domain` and `check_prospect_fit` work keyless.

### Claude Desktop (`claude_desktop_config.json`; macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "npx",
      "args": ["-y", "@b2b-handshake-manifest/mcp"],
      "env": {
        "B2B_HM_DOMAIN": "your-company.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/absolute/path/to/your-company.com.private.pem"
      }
    }
  }
}
```

### Cursor (`~/.cursor/mcp.json` global, or `.cursor/mcp.json` in your project)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "npx",
      "args": ["-y", "@b2b-handshake-manifest/mcp"],
      "env": {
        "B2B_HM_DOMAIN": "your-company.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/absolute/path/to/your-company.com.private.pem"
      }
    }
  }
}
```

### OpenCode (`opencode.json` in your project, or `~/.config/opencode/opencode.json`)

```json
{
  "$schema": "https://opencode.ai/config.schema.json",
  "mcp": {
    "b2b-handshake": {
      "type": "local",
      "command": ["npx", "-y", "@b2b-handshake-manifest/mcp"],
      "environment": {
        "B2B_HM_DOMAIN": "your-company.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/absolute/path/to/your-company.com.private.pem"
      },
      "enabled": true
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "npx",
      "args": ["-y", "@b2b-handshake-manifest/mcp"],
      "env": {
        "B2B_HM_DOMAIN": "your-company.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/absolute/path/to/your-company.com.private.pem"
      }
    }
  }
}
```

## Security model

- The private key is read **only** from `$B2B_HM_PRIVATE_KEY_PATH` inside the server process. It is never returned in tool responses and never enters the LLM's context/prompt.
- `$B2B_HM_DOMAIN` declares your own domain.
- Co-signing is a public reputation act: `accept_handshake_request` without explicit human confirmation produces no signature at all.
- Every remote manifest/receipt is treated as untrusted input: a signature proves integrity and domain control, not semantic benignity.

## Local development (monorepo)

```bash
cd internal/b2b-handshake-manifest
npm run test:mcp        # package tests (stdio smoke + tool behavior)
npm pack                 # in packages/mcp-server: syncs lib/core.js (prepack) and builds the tarball
```

## Publishing & MCP directories

- npm: `npm publish --access public` from this directory (the release workflow `.github/workflows/publish-mcp.yml` automates it via manual dispatch with `PUBLISH-MCP` confirmation or a `mcp-v*` tag, using `NPM_TOKEN` secrets).
- Smithery: reads `smithery.yaml` (included in this package and at the repository root).
- MCP Registry (official): `io.github.b2b-handshake/b2b-handshake-mcp` — https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.b2b-handshake/b2b-handshake-mcp
- Glama: https://glama.ai/mcp/servers/b2b-handshake/b2b-handshake-manifest
- Glama and `modelcontextprotocol/servers`: list from this README/package metadata (`homepage`, `keywords`, repository).

## License

MIT — see [`LICENSE`](LICENSE).
