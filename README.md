<div align="center">

<img src="assets/GATE.png" alt="GATE Logo" width="180" />

# GATE v2.0.0 — Zero-Trust Edge API & AI/MCP Security Gateway

**Lightweight, zero-dependency Cloudflare Worker gateway by DECTRAX. MIT licensed, standalone, and opt-in telemetry.**

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/dectrax-security/gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3-black)](https://www.typescriptlang.org/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-black)](https://workers.cloudflare.com/)

</div>

---

**GATE** runs at the Cloudflare edge in front of internal REST APIs, AI/MCP tool endpoints, or OT/BMS command backends. It enforces fail-closed authentication, bounded pre-parse rate limiting, SSRF and redirect protection, strict JSON/MCP validation, optional threat-intelligence blocking, and stealth decoy responses — with **zero runtime dependencies** and **zero silent phone-home**.

## What changed in v2.0.0
- **Modular architecture:** split the 1,670-line `src/index.ts` monolith into focused modules under `src/`.
- **Fail-closed auth:** empty/missing `GATE_API_KEY` never passes; uses constant-time comparison and SHA-256 hashed KV keys (`key_sha256:<hex>`).
- **SSRF & redirect hardening:** enforces HTTPS by default, rejects embedded URL credentials, validates `allowed_upstreams` (exact and `*.domain`), uses `redirect: "manual"` with hop-by-hop SSRF re-validation, and checks webhook URLs.
- **Bounded rate limiting:** runs before JSON parsing and prunes expired/excess buckets to prevent memory exhaustion under randomized-IP floods.
- **Validation hardening:** body byte cap (`64 KB`), plain-object checks blocking Arrays and `__proto__`/`constructor`/`prototype`, proper `^...$` pattern anchoring, `max_length: 0` fix, `Number.isFinite()`, and contextual threat signatures (no blind `;` false positives).
- **Opt-in DentiGrid intel & signed telemetry:** supports both JSON feeds and plain-text EDLs (e.g., `https://api.grid.dectrax.com/v1/edl/community.txt`) plus CIDR matching, KV snapshot hydration, and `scheduled()` cron refresh. Outbound alerts never fire unless explicitly configured, and include `X-Dectrax-Signature: sha256=<hex>` when `TELEMETRY_SIGNING_SECRET` is set.
- **Stealth deception:** `HONEYPOT_DECEIVE` mode returns ordinary, plausible JSON with opaque `ref_*` correlation tokens instead of obvious giveaway strings.
- **Optional REST & AI/MCP modes:** keep default `POST` command-gateway mode or enable path-based REST routing (`routes`) and JSON-RPC 2.0 MCP tool allowlisting (`mcp`).
- **Health endpoints:** unauthenticated `GET /health` and authenticated `GET /status` (exposes no secrets).

## Architecture

```text
src/
├── index.ts                 # Worker fetch() + scheduled() entrypoint
├── types.ts                 # Strict Env, config, intel, and event types
├── config.ts                # Bundled gate.config.json loader + KV hot-reload
├── routes/health.ts         # GET /health (liveness) & GET /status (auth)
├── security/
│   ├── auth.ts              # Fail-closed Bearer, timing-safe, SHA-256 KV keys
│   ├── ssrf.ts              # IPv4/IPv6/dword/rebinding, scheme & host allowlist
│   ├── rateLimit.ts         # Bounded pre-parse per-IP edge limiter
│   └── validate.ts          # Byte cap, schema, MCP JSON-RPC, threat filters
├── intel/dentigrid.ts       # Opt-in JSON + .txt EDL + CIDR sync + KV snapshot
├── deception/decoy.ts       # Stealth realistic replies + opaque ref_* tokens
├── telemetry/dispatch.ts    # Opt-in SSRF-checked HMAC-SHA256 webhook dispatch
└── proxy/upstream.ts        # Redirect-safe HTTP forwarding + CORS allowlist
```

## Quickstart

```bash
git clone https://github.com/dectrax-security/gate.git
cd gate
npm install
cp .env.example .dev.vars
# Edit .dev.vars and set a strong GATE_API_KEY
npm run dev
```

Verify locally:

```bash
curl -s http://localhost:8787/health
curl -s -H "Authorization: Bearer change-me-local-dev-key" http://localhost:8787/status
```

## Configuration & Starter Profiles

Edit [gate.config.json](gate.config.json) (bundled directly as the default config — no stale duplicated fallback copy), or copy a preset from `examples/profiles/`:

- [examples/profiles/rest-api.json](examples/profiles/rest-api.json) — path-based REST reverse proxy with `allowed_upstreams` and CORS allowlist.
- [examples/profiles/mcp-gateway.json](examples/profiles/mcp-gateway.json) — AI/MCP JSON-RPC 2.0 `tools/call` allowlist and prompt-injection filtering.
- [examples/profiles/proptech-bms.json](examples/profiles/proptech-bms.json) — legacy smart-building/BMS 8-command preset preserved with `HONEYPOT_DECEIVE` mode.

To hot-reload config or store hashed API tokens without redeploying, bind a Cloudflare KV namespace as `GATE_KV` in [wrangler.toml](wrangler.toml):
- Store config JSON under key `gate_config`.
- Store active API tokens under `key_sha256:<sha256-hex-of-token>` (never store raw tokens).

## Opt-in Threat Intelligence & Signed Telemetry

GATE **does not** send telemetry or pull feeds unless you configure them:

```bash
# Optional: pull DECTRAX community or authenticated EDL/JSON feed
wrangler secret put DENTIGRID_FEED_TOKEN
# Set DENTIGRID_API_URL=https://api.grid.dectrax.com/v1/edl/community.txt

# Optional: send HMAC-SHA256 signed violation events to your SIEM/webhook
wrangler secret put TELEMETRY_WEBHOOK_URL
wrangler secret put TELEMETRY_SIGNING_SECRET
```

Uncomment the `[triggers]` cron block in [wrangler.toml](wrangler.toml) to refresh threat intelligence every 5 minutes automatically.

## Verification

```bash
npm run type-check      # Strict TypeScript check
npm test                # Unit, security-regression, intel, M2M & E2E suites
npm run dry-run         # Cloudflare Worker bundle validation
npm run test:integration # Against a live `wrangler dev --port 8787` instance
```

## Deployment

```bash
wrangler secret put GATE_API_KEY
npm run deploy
```

## Support & License

Licensed under the [MIT License](LICENSE). Questions or security reports: **help@dectrax.com**.
