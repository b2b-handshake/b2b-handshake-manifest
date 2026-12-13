# B2B Handshake Manifest (B2B-HM)

> **EN:** A signed public manifest where a company declares what it offers, what it needs, and under what rules it accepts B2B contact — so humans and AI agents can reach out peer to peer with less uncertainty.
>
> **ES:** [Lee la versión en español](README.es.md)

Status: **v0.2**. `B2B-HM/0.1` manifests remain fully valid; v0.2 adds the Level 0/1/2 adoption ladder, co-signed receipts, and the `@b2b-handshake-manifest/mcp` server. The signing format and hard rules are stable for early adoption.

## Principles

- **100% free, open, decentralized, and neutral.** It is not a commercial product or a sales funnel; it belongs to no company and depends on no central server. Anyone may adopt, verify, or implement the protocol without asking permission.
- **Whitelist culture.** *"Forget blacklists — let's do whitelists."* The manifest rewards and gives visibility to those who do things well: verifiable offers, declared response times, and permanence commitments.
- **Less noise, better conversations.** Each participant declares upfront whether they accept context, pitches, or newsletters — and at what cadence. AI agents stop guessing, and companies stop receiving unqualified contact.

## What a manifest is

A public JSON file at `https://your-company.com/.well-known/b2b-handshake.json`, Ed25519-signed and anchored to your domain via a DNS TXT record. It contains:

- **Verifiable identity** (`identity`): who you are and under which domain you operate.
- **Capabilities** (`capabilities`, max. 5): what you offer, each with linkable evidence (`proofs`).
- **Needs** (`needs`): what you are actively looking for.
- **Contact policy** (`contact_policy`): response SLA (≤72 business hours), business hours, allowed intents, and cadence limits.
- **Trust** (`trust`): public key, SHA-256 hash of the content, signature, and chain to the previous manifest.

## Hard rules

| Rule | Value |
|---|---|
| Core capabilities | max. 5, each with ≥1 HTTPS proof |
| Minimum stay for a new capability (lock) | 30 days |
| Cooldown after removing a capability | 180 days |
| Manifest validity (TTL) | 90 days (quarterly re-signing) |
| Maximum response SLA | 72 business hours |
| Recommended cadence (not a constant) | max. 1 follow-up every 7 days; 30-day cooldown after rejection/close |

These rules are not suggestions: `tools/validate.js` enforces them, and any verifier can check them against the public history (`/.well-known/b2b-changelog.json` and `/.well-known/b2b-history/<hash>.json`).

## Adoption in 2 steps

### Step 1 — Publish your manifest (5 minutes)

See the guided walkthrough in [`skills/b2b-hm-setup/SKILL.md`](skills/b2b-hm-setup/SKILL.md) (designed for an AI agent to follow with you):

```bash
# 1. Generate your Ed25519 key pair (the private key stays local, 0600, out of the repo)
node tools/keygen.js your-company.com --out-dir ~/.b2b-hm/keys

# 2. Create the TXT the command prints in your DNS:
#    Host: _b2b-hm.your-company.com   Value: v=b2b-hm0.1; k=ed25519; p=<public key>

# 3. Complete your manifest as a draft (status: "draft"; examples/baitolab.json
#    is a real reference case), validate it, and review the impact preflight:
node tools/validate.js your-manifest.draft.json --draft
node tools/sign.js your-manifest.draft.json --dry-run

# 4. With your explicit confirmation, promote and sign it (draft -> published):
node tools/sign.js your-manifest.draft.json --key ~/.b2b-hm/keys/your-company.com.private.pem --approve

# 5. Validate against your DNS and publish the signed result at /.well-known/
node tools/validate.js b2b-handshake.json --dns
```

### Step 2 — Agent-assisted operation

For operators who already published: local history base, quarterly re-signings, cooldown ledger, and a local peer *Radar*. Guide in [`skills/b2b-hm-agent-ops/SKILL.md`](skills/b2b-hm-agent-ops/SKILL.md). The full specification lives in [`SPEC.md`](SPEC.md).

## Repository structure

```text
b2b-handshake-manifest/
├── README.md                       # This file (English)
├── README.es.md                    # Spanish version
├── SPEC.md                         # Technical specification (B2B-HM/0.1 + v0.2 §12)
├── LICENSE                         # MIT
├── schema/
│   ├── b2b-handshake.schema.json        # Strict JSON Schema 0.1 (2020-12)
│   ├── b2b-handshake-0.2.schema.json    # v0.2 manifest schema (reputation, levels)
│   ├── b2b-handshake-request-0.2.schema.json  # HandshakeRequest
│   └── b2b-handshake-receipt-0.2.schema.json  # HandshakeReceipt
├── tools/
│   ├── lib/core.js                 # Canonicalization, hash, signing, hard rules, discovery, receipts
│   ├── keygen.js                   # Generates Ed25519 pair + DNS TXT line
│   ├── sign.js                     # Signs, chains previous_hash, stores snapshot
│   ├── validate.js                 # Hard-rule validator (+ optional DNS)
│   ├── receipt-create.js           # Step 1: create a handshake request
│   ├── receipt-accept.js           # Step 2: verify + co-sign (requires --confirm-human)
│   └── receipt-verify.js           # Verify a receipt (+ anti-Sybil audit mode)
├── packages/
│   └── mcp-server/                 # @b2b-handshake-manifest/mcp (self-contained stdio server)
├── examples/
│   └── baitolab.json               # Case zero: reference draft manifest (signing input)
└── skills/
    ├── b2b-hm-setup/SKILL.md       # Step 1: 5-min interview -> manifest + /b2b
    ├── b2b-hm-agent-ops/SKILL.md   # Step 2: operation, SLAs, cooldowns, local Radar
    ├── b2b-prospector-agent/SKILL.md  # Discover before contacting anyone
    └── b2b-handshake-manager/SKILL.md # Two-step co-signed receipt management
```

## Security

- The private key **never** enters git, a manifest, or a chat. Whoever holds it can sign as your domain.
- The DNS TXT only exposes the *public* key: anyone can verify your manifests without trusting an intermediary.
- `sign.js` refuses to sign incomplete drafts and manifests that fail the hard rules (fail-closed).

## Case zero

`examples/baitolab.json` is the first real manifest: [Baitolab](https://baitolab.cl)'s, the protocol's reference implementation. In this repo it lives as a `status: "draft"` input (unsigned, clocks inactive): validate it with `validate --draft`, review with `sign --dry-run`, and seal it only with `sign --approve` after the emitter's final review. The signed, published version lives at `https://baitolab.cl/.well-known/b2b-handshake.json` (anchored by DNS TXT `_b2b-hm.baitolab.cl`).

## v0.2 — adoption ladder and co-signed receipts

- **Levels 0/1/2:** Level 0 is discovery-only (`<link rel="b2b-handshake">` or `<script type="application/b2b-handshake+json">`, no DNS or keys), Level 1 is the standard (`/.well-known/` + DNS TXT + Ed25519), and Level 2 is hybrid (`manifest_url` in the DNS TXT lets you host the JSON outside your CMS). Details in `SPEC.md` §12.1.
- **Co-signed receipts:** two-step flow `HandshakeRequest` → `HandshakeReceipt` (`tools/receipt-create.js`, `receipt-accept.js`, `receipt-verify.js`), voluntary publication at `/.well-known/b2b-handshakes.json`, and neutral rejection with no penalty. See `SPEC.md` §12.2.
- **MCP server:** `@b2b-handshake-manifest/mcp` in [`packages/mcp-server`](packages/mcp-server/README.md) (private key isolated outside the LLM, mandatory human confirmation when accepting). Quick start:

```bash
npx -y @b2b-handshake-manifest/mcp
```

Per-client configuration for Claude Desktop, Cursor, OpenCode, and Windsurf lives in [`packages/mcp-server/README.md`](packages/mcp-server/README.md); the `b2b-prospector-agent` and `b2b-handshake-manager` skills govern agent behavior.

## License

MIT — see [`LICENSE`](LICENSE). Use it, implement it, and publish freely; if you adopt the protocol, a peer attestation in your manifest (`trust.peer_attestations`) is welcome, never mandatory.

> This protocol describes a technical format and rules for commercial coexistence. It is not legal advice nor a guarantee about the companies adopting it: always verify the manifest, its history, and the linked evidence.
