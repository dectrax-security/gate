# GATE — Zero-Trust API Security Gateway

<div align="center">

**Lock down your Building Management APIs at the edge. One worker. Six security layers. Zero stored data.**

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/DentiSystems-HQ/gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3-blue)](https://www.typescriptlang.org/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-orange)](https://workers.cloudflare.com/)

</div>

---

GATE is a Cloudflare Worker that sits between your frontend and your BMS/PropTech APIs. Every request passes through six security checks before it reaches your upstream service. If any check fails, the request is dropped. No exceptions.

It runs on Cloudflare's edge network — the same infrastructure that protects 20% of the internet — so your validation happens in the nearest datacenter, not on your origin server.

---

## How it works

```
Client  ──POST──▶  GATE (Cloudflare Edge)  ──▶  Your BMS API

                   │ 1. CORS check
                   │ 2. Method check (POST only)
                   │ 3. Bearer token auth
                   │ 4. Command + parameter whitelist
                   │ 5. Threat pattern scan
                   │ 6. Forward to upstream
```

A request either passes all six layers and gets forwarded, or it gets rejected with the appropriate HTTP status code. That's it.

### What gets blocked

| Layer | What it catches | Response |
|:------|:----------------|:---------|
| Method gate | Anything that isn't POST | 405 |
| Auth | Missing or wrong Bearer token | 401 |
| Schema whitelist | Unknown commands, unknown parameters, wrong types, out-of-range values | 403 |
| Threat detection | SQL injection, OS command injection, prompt injection, XSS | 403 |

### What gets through

A properly authenticated request with a whitelisted command, valid parameters, and no threat patterns. GATE strips everything except `command` and `params`, then forwards a clean payload to your upstream API.

---

## Quick start

```bash
git clone https://github.com/DentiSystems-HQ/gate.git
cd gate
npm install
```

Create a `.dev.vars` file in the project root:

```
GATE_API_KEY=your-secret-key-here
```

Start the local dev server:

```bash
npm run dev
```

The worker runs at `http://localhost:8787`.

### Send a test request

```bash
curl -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer your-secret-key-here" \
  -d '{
    "target_url": "https://your-bms-api.example.com/endpoint",
    "command": "get_property_details",
    "params": { "property_id": "prop_123" }
  }'
```

### Try to break it

```bash
# SQL injection — blocked (403)
curl -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer your-secret-key-here" \
  -d '{
    "target_url": "https://your-bms-api.example.com/endpoint",
    "command": "get_property_details",
    "params": { "property_id": "1 OR 1=1 DROP TABLE users" }
  }'

# Unknown parameter — blocked (403)
curl -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer your-secret-key-here" \
  -d '{
    "target_url": "https://your-bms-api.example.com/endpoint",
    "command": "get_property_details",
    "params": { "property_id": "prop_123", "admin": "true" }
  }'

# No auth header — blocked (401)
curl -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "https://your-bms-api.example.com/endpoint",
    "command": "get_property_details",
    "params": { "property_id": "prop_123" }
  }'
```

---

## Request format

Every request to GATE follows the same structure:

```json
{
  "target_url": "https://api.example.com/endpoint",
  "command": "get_property_details",
  "params": {
    "property_id": "prop_123"
  }
}
```

| Field | Type | Description |
|:------|:-----|:------------|
| `target_url` | string | The upstream API endpoint to forward to |
| `command` | string | Must match a whitelisted command |
| `params` | object | Must only contain whitelisted parameters for that command |

GATE strips the `target_url` before forwarding. Your upstream only receives `command` and `params`.

---

## Whitelisted commands

These are the default commands. Edit `gate.config.json` to add your own.

| Command | Parameters | Description |
|:--------|:-----------|:------------|
| `get_property_details` | `property_id` | Retrieve property metadata |
| `update_hvac_setpoint` | `device_id`, `temperature_celsius` | Change HVAC temperature |
| `generate_report` | `report_type`, `date_range` | Generate energy/occupancy reports |
| `get_sensor_data` | `sensor_id`, `time_range` | Pull sensor readings |
| `list_devices` | `building_id`, `device_type` | List devices by building or type |
| `update_access_control` | `zone_id`, `access_level`, `user_id` | Update zone permissions |
| `get_energy_metrics` | `building_id`, `start_date`, `end_date` | Pull energy consumption data |
| `trigger_alert` | `alert_type`, `severity`, `target_device` | Fire a security or ops alert |

Every parameter has type validation, length limits, regex patterns, and enum constraints defined in `gate.config.json`. Anything outside those boundaries gets a 403.

---

## Configuration

All command and parameter rules live in `gate.config.json`:

```json
{
  "version": "1.1.0",
  "security_mode": "STRICT_BLOCK",
  "commands": {
    "your_command": {
      "description": "What this command does",
      "parameters": {
        "your_param": {
          "type": "string",
          "required": true,
          "max_length": 50,
          "pattern": "^[a-zA-Z0-9_-]+$"
        }
      }
    }
  }
}
```

### Parameter validation options

| Option | Type | What it does |
|:-------|:-----|:-------------|
| `type` | `"string"` `"number"` `"boolean"` | Enforces JavaScript type |
| `required` | boolean | Rejects request if parameter is missing |
| `max_length` | number | Max string length |
| `min` / `max` | number | Numeric range boundaries |
| `pattern` | string | Regex pattern the value must match |
| `enum` | array | Allowed values list |

### Security modes

| Mode | Behavior |
|:-----|:---------|
| `STRICT_BLOCK` | Returns 403 with error details. Default. |
| `HONEYPOT_DECEIVE` | Returns 200 with fake data containing canary traps. Sends alert to your SIEM webhook. Use this for threat intelligence. |

---

## Threat detection

GATE scans the entire request body for these patterns:

| Category | Examples blocked |
|:---------|:----------------|
| SQL injection | `DROP TABLE`, `TRUNCATE`, `DELETE FROM`, `ALTER TABLE`, `INSERT INTO` |
| OS command injection | `;`, `&&`, `\|\|`, `` ` ``, `$()` |
| Prompt injection | "ignore previous instructions", "disregard all prior", "forget everything" |
| Script injection | `<script>`, `javascript:`, `onclick=`, `onerror=` |

Matching any pattern returns 403 and logs a security alert.

---

## Deploy to Cloudflare

```bash
# Login to Cloudflare
npx wrangler login

# Set your API key as a secret (not in plaintext config)
npx wrangler secret put GATE_API_KEY
# Enter: your-production-api-key

# Deploy
npm run deploy
```

For custom domains, add to `wrangler.toml`:

```toml
[env.production]
route = "https://api.yourdomain.com/gate/*"
zone_id = "your-cloudflare-zone-id"
```

Then deploy with:

```bash
npm run deploy -- --env production
```

---

## Running tests

Start the dev server in one terminal, then run tests in another:

```bash
# Terminal 1
npm run dev

# Terminal 2
npm run test
```

The test suite covers all 6 security layers — CORS, auth, schema validation, parameter boundaries, threat detection, and upstream forwarding.

---

## Project structure

```
gate/
├── src/
│   └── index.ts           # The entire worker — all security logic in one file
├── test/
│   └── integration.test.ts # 14 integration tests
├── gate.config.json        # Command whitelist and parameter validation rules
├── wrangler.toml           # Cloudflare Worker config
├── tsconfig.json           # TypeScript strict mode
├── package.json
└── .env.example
```

One file. No framework dependencies. No runtime dependencies. Just TypeScript compiled to a Cloudflare Worker.

---

## How developers will use this

**If you're building a PropTech or BMS product**, GATE goes between your frontend and your building APIs. Your frontend talks to GATE's URL instead of hitting your API directly.

**If you're a security team**, GATE gives you a default-deny gateway you can deploy in minutes. Add your commands to the config, set your API key, deploy. Every request that doesn't match your whitelist gets dropped.

**If you're integrating with DentiGrid**, GATE handles the API security layer while DentiGrid handles threat intelligence. GATE blocks the bad requests; DentiGrid traps and analyzes the attackers behind them.

---

## Response codes

| Code | Meaning |
|:-----|:--------|
| 200 | Request forwarded, upstream responded |
| 400 | Bad request — invalid JSON, missing fields |
| 401 | Unauthorized — missing or wrong Bearer token |
| 403 | Forbidden — failed schema validation or threat detected |
| 405 | Method not allowed — only POST accepted |
| 502 | Bad gateway — upstream service unreachable |

---

## Contributing

1. Fork the repo
2. Create a branch (`git checkout -b feature/your-feature`)
3. Make your changes
4. Run `npm run type-check` (must pass with zero errors)
5. Open a pull request

### Adding a new command

Add it to `gate.config.json` and to the fallback config in `src/index.ts`. Both must match.

### Adding a new threat pattern

Add your regex to the `THREAT_PATTERNS` array in `src/index.ts`.

---

## License

MIT — do whatever you want with it.

---

<div align="center">

**Built by [DentiSystems](https://denti.systems)**

GATE is part of the DentiSystems security infrastructure.
For our threat intelligence platform, see [DentiGrid](https://grid.denti.systems).

</div>
