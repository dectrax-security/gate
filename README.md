<div align="center">

<img src="assets/GATE.png" alt="GATE Logo" width="220" />

# GATE by Dectrax — Zero-Trust API Security Gateway

**Lightweight, zero-trust reverse proxy worker for APIs. Deploy anywhere on Cloudflare. 100% Standalone & Open Source.**

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/DentiSystems-HQ/gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3-blue)](https://www.typescriptlang.org/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-orange)](https://workers.cloudflare.com/)

</div>

---

**GATE** is a standalone, lightweight Cloudflare Worker reverse proxy that enforces zero-trust security for Building Management Systems (BMS), PropTech, IoT, and HTTP APIs.

It runs directly on Cloudflare's global edge network with **zero external dependencies**, **zero database requirements**, and **zero vendor lock-in**. Every incoming HTTP request is inspected, validated against a default-deny schema, and filtered for threat patterns before reaching your upstream origin API.

---

## 📋 Table of Contents

1. [Architecture & Request Flow](#-architecture--request-flow)
2. [Prerequisites](#-prerequisites)
3. [Step 1: Installation & Repository Setup](#step-1-installation--repository-setup)
4. [Step 2: Environment Configuration](#step-2-environment-configuration)
5. [Step 3: Whitelist & Schema Configuration (`gate.config.json`)](#step-3-whitelist--schema-configuration-gateconfigjson)
6. [Step 4: Running Locally (`npm run dev`)](#step-4-running-locally-npm-run-dev)
7. [Step 5: Testing GATE with cURL Examples](#step-5-testing-gate-with-curl-examples)
8. [Step 6: Security Modes & Webhook Alerts](#step-6-security-modes--webhook-alerts)
9. [Step 7: Automated Testing](#step-7-automated-testing)
10. [Step 8: Production Deployment to Cloudflare](#step-8-production-deployment-to-cloudflare)
11. [Step 9: Monitoring & Real-Time Logs](#step-9-monitoring--real-time-logs)
12. [API Reference & Status Codes](#-api-reference--status-codes)
13. [Troubleshooting](#-troubleshooting)

---

## 🏗️ Architecture & Request Flow

GATE acts as a protective shield in front of your upstream destination servers:

```text
Client Application ──POST──▶ GATE (Cloudflare Edge Worker) ──▶ Upstream Origin API

                             │
                             ├─▶ 1. CORS Preflight (OPTIONS -> 200 OK)
                             ├─▶ 2. Method Gate (Only POST allowed -> 405)
                             ├─▶ 3. Bearer Token Auth (Matches GATE_API_KEY -> 401)
                             ├─▶ 4. DentiGrid Threat Intelligence Enforcement (Local Cache / IP Block -> 403)
                             ├─▶ 5. Schema Whitelist & Bounds Validation (Default-Deny -> 403)
                             ├─▶ 6. Threat Pattern Filter (SQLi, XSS, Command Injection -> 403)
                             └─▶ 7. Forward Payload to Target URL (200 / 502)
```

### Security Pipeline Details

1. **CORS Preflight**: Responds automatically to `OPTIONS` preflight requests with standard cross-origin headers (`Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: POST, OPTIONS`).
2. **HTTP Method Validation**: Restricts access strictly to `POST` requests. All other methods (`GET`, `PUT`, `DELETE`) are rejected with `405 Method Not Allowed`.
3. **Bearer Token Authentication**: Verifies that the `Authorization: Bearer <key>` request header matches your configured secret (`GATE_API_KEY`). Requests missing or providing incorrect credentials receive `401 Unauthorized`.
4. **Schema Whitelist Enforcement**: Evaluates the `command` and `params` against `gate.config.json`. Unlisted commands or unexpected parameters trigger `403 Forbidden`. Value boundaries (string lengths, numeric min/max, regex formats, and enums) are strictly enforced.
5. **Threat Pattern Detection**: Scans payload text for malicious attack vectors:
   - **SQL Injection**: `DROP`, `TRUNCATE`, `DELETE FROM`, `ALTER TABLE`, `INSERT INTO`
   - **OS Command Injection**: `;`, `&&`, `||`, backticks, `$()`
   - **Script Injection (XSS)**: `<script>` tags, `javascript:` URIs, inline event handlers (`onclick=`)
   - **Prompt Injection**: `ignore previous instructions`, `disregard all prior`
6. **Upstream Request Forwarding**: Strips GATE routing metadata, preserves correlation headers (`X-Request-ID`, `X-Forwarded-By`), and forwards the clean payload directly to the specified `target_url`.

---

## ⚙️ Prerequisites

Before getting started, ensure you have:

- **Node.js**: v18.0.0 or higher ([Node.js Download](https://nodejs.org/))
- **npm**: v9.0.0 or higher (included with Node.js)
- **Cloudflare Account**: Free or Paid ([Sign Up](https://dash.cloudflare.com/sign-up))
- **Wrangler CLI**: Installed locally or run via `npx wrangler`

---

## Step 1: Installation & Repository Setup

Clone the repository and install dependencies:

```bash
# 1. Clone the repository
git clone https://github.com/DentiSystems-HQ/gate.git

# 2. Change directory into the repository
cd gate

# 3. Install dependencies
npm install
```

---

## Step 2: Environment Configuration

GATE requires an API key secret (`GATE_API_KEY`) to authorize incoming requests.

### Local Development Setup

Create a `.dev.vars` file in the root of the project. Wrangler automatically reads this file during local development (`npm run dev`):

```env
# .dev.vars
GATE_API_KEY=test-gate-api-key-12345
```

You can also copy the provided environment template:

```bash
cp .env.example .env
```

---

## Step 3: Whitelist & Schema Configuration (`gate.config.json`)

All authorization rules, allowed commands, and parameter validation criteria are defined in `gate.config.json`.

### Parameter Rule Options

| Parameter Rule | Type | Description |
|:---|:---|:---|
| `type` | `"string"` \| `"number"` \| `"boolean"` | Mandatory JSON data type. |
| `required` | `boolean` | Rejects the request if this parameter is missing. |
| `max_length` | `number` | Sets the maximum character length for string values. |
| `min` / `max` | `number` | Sets numerical minimum and maximum limits. |
| `pattern` | `string` | Regex pattern that string values must strictly match. |
| `enum` | `array` | Whitelist array of exact permitted string values. |

### Complete Example `gate.config.json`

```json
{
  "version": "1.1.0",
  "security_mode": "STRICT_BLOCK",
  "webhook_alert_url": "https://your-siem.example.com/alerts",
  "commands": {
    "get_property_details": {
      "description": "Retrieve property metadata and details",
      "parameters": {
        "property_id": {
          "type": "string",
          "required": true,
          "max_length": 50,
          "pattern": "^[a-zA-Z0-9_-]+$"
        }
      }
    },
    "update_hvac_setpoint": {
      "description": "Update HVAC temperature setpoint",
      "parameters": {
        "device_id": {
          "type": "string",
          "required": true,
          "max_length": 50,
          "pattern": "^[a-zA-Z0-9_-]+$"
        },
        "temperature_celsius": {
          "type": "number",
          "required": true,
          "min": -50,
          "max": 50
        }
      }
    },
    "generate_report": {
      "description": "Generate energy or occupancy reports",
      "parameters": {
        "report_type": {
          "type": "string",
          "required": true,
          "enum": ["energy", "occupancy", "compliance"],
          "max_length": 20
        },
        "date_range": {
          "type": "string",
          "required": true,
          "max_length": 100,
          "pattern": "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z/\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$"
        }
      }
    }
  }
}
```

### Adding a Custom Command

To add a new command (e.g., `unlock_door`), append it to the `commands` object in `gate.config.json`:

```json
"unlock_door": {
  "description": "Unlock building entry door",
  "parameters": {
    "door_id": {
      "type": "string",
      "required": true,
      "max_length": 30,
      "pattern": "^door_[a-zA-Z0-9_]+$"
    },
    "duration_seconds": {
      "type": "number",
      "required": true,
      "min": 1,
      "max": 60
    }
  }
}
```

---

## Step 4: Running Locally (`npm run dev`)

Start the local Cloudflare Worker development server using Wrangler:

```bash
npm run dev
```

The output will indicate that Wrangler is running locally:

```text
 ⛅️ wrangler 3.x.x
 Ready on http://localhost:8787
```

---

## Step 5: Testing GATE with cURL Examples

### 1. CORS Preflight Request (`OPTIONS`)

```bash
curl -i -X OPTIONS http://localhost:8787 \
  -H "Access-Control-Request-Method: POST" \
  -H "Origin: http://localhost:3000"
```

**Expected Response (`200 OK`)**:
```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: POST, OPTIONS
Access-Control-Allow-Headers: Content-Type, Authorization
```

---

### 2. Valid Protected Request (`200 OK` / `502 Bad Gateway`)

```bash
curl -i -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer test-gate-api-key-12345" \
  -d '{
    "target_url": "https://httpbin.org/post",
    "command": "get_property_details",
    "params": {
      "property_id": "prop_building_402"
    }
  }'
```

**Expected Result**: Request passes validation and is forwarded to `https://httpbin.org/post`.

---

### 3. Missing Authorization Header (`401 Unauthorized`)

```bash
curl -i -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "https://api.example.com/property",
    "command": "get_property_details",
    "params": { "property_id": "prop_101" }
  }'
```

**Expected Response (`401 Unauthorized`)**:
```json
{
  "error": "Unauthorized",
  "message": "Authorization header missing"
}
```

---

### 4. Unwhitelisted Parameter (`403 Forbidden`)

```bash
curl -i -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer test-gate-api-key-12345" \
  -d '{
    "target_url": "https://api.example.com/property",
    "command": "get_property_details",
    "params": {
      "property_id": "prop_101",
      "admin_override": true
    }
  }'
```

**Expected Response (`403 Forbidden`)**:
```json
{
  "error": "Forbidden",
  "message": "Parameter 'admin_override' is not allowed for command 'get_property_details'"
}
```

---

### 5. Parameter Out of Range (`403 Forbidden`)

```bash
curl -i -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer test-gate-api-key-12345" \
  -d '{
    "target_url": "https://api.example.com/hvac",
    "command": "update_hvac_setpoint",
    "params": {
      "device_id": "hvac_01",
      "temperature_celsius": 150
    }
  }'
```

**Expected Response (`403 Forbidden`)**:
```json
{
  "error": "Forbidden",
  "message": "Parameter 'temperature_celsius': Number must be <= 50"
}
```

---

### 6. Threat Detection — SQL Injection Attempt (`403 Forbidden`)

```bash
curl -i -X POST http://localhost:8787 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer test-gate-api-key-12345" \
  -d '{
    "target_url": "https://api.example.com/property",
    "command": "get_property_details",
    "params": {
      "property_id": "prop_101; DROP TABLE properties; --"
    }
  }'
```

**Expected Response (`403 Forbidden`)**:
```json
{
  "error": "Forbidden",
  "message": "Request contains potentially malicious content"
}
```

---

## Step 6: Security Modes & Webhook Alerts

Configure `security_mode` in `gate.config.json`:

### `STRICT_BLOCK` (Default)
Standard zero-trust mode. Drops suspicious requests immediately and returns explicit HTTP `401`, `403`, or `405` error responses.

### `HONEYPOT_DECEIVE`
Deception mode for threat intelligence gathering. When an attacker sends an unwhitelisted parameter or threat payload, GATE does **not** return a 403 error. Instead:

1. Returns a `200 OK` status with synthetic mock data containing canary markers (`SECURITY_CANARY_...`).
2. Dispatches an asynchronous security alert webhook to your SIEM/alert endpoint (`webhook_alert_url`).

---

## Step 7: Automated Testing

GATE includes an integration test suite verifying TypeScript compilation and security enforcement.

### Running TypeScript Check

```bash
npm run type-check
```

### Running Integration Tests

Ensure the local dev server is running, then run:

```bash
# Terminal 1
npm run dev

# Terminal 2
npm run test
```

---

## Step 8: Production Deployment to Cloudflare

Deploy GATE globally to Cloudflare Workers in under two minutes:

### 1. Authenticate Wrangler CLI

```bash
npx wrangler login
```

### 2. Set Production Secrets

Store your production API key securely in Cloudflare Secret storage (do not commit secrets to git):

```bash
npx wrangler secret put GATE_API_KEY
```

When prompted, paste your secret key (e.g., `your-production-secret-api-key`).

### 3. Deploy Worker

```bash
npm run deploy
```

Wrangler will output your live production URL:

```text
Uploaded gate (0.85 sec)
Published gate (1.20 sec)
  https://gate.<your-subdomain>.workers.dev
```

### 4. Custom Domain Routing (Optional)

To bind GATE to your custom domain, update `wrangler.toml`:

```toml
name = "gate"
main = "src/index.ts"
compatibility_date = "2026-01-01"

[env.production]
route = "https://api.yourdomain.com/gate/*"
zone_id = "your-cloudflare-zone-id"
```

Deploy to production route:

```bash
npm run deploy -- --env production
```

---

## Step 9: Monitoring & Real-Time Logs

Monitor incoming edge traffic and security events in real-time using Wrangler tail logs:

```bash
npx wrangler tail
```

### Log Output Example

```text
[GATE] [req_a8f9x2_1785057000000] Request forwarded successfully: get_property_details -> building-api.example.com
[GATE] [req_b1c2d3_1785057005000] Authorization failed: Authorization header missing from 203.0.113.10
[GATE] [req_e5f6g7_1785057010000] SECURITY ALERT: Threat pattern detected [\b(DROP|TRUNCATE)...] from 198.51.100.44
```

---

## 📊 API Reference & Status Codes

GATE standardizes all edge responses:

| HTTP Status | Meaning | Reason / Cause |
|:---|:---|:---|
| **`200 OK`** | Request Passed | Request authorized, validated, and forwarded to upstream origin. |
| **`400 Bad Request`** | Invalid Format | Request body is empty, not JSON, or missing required fields (`target_url`, `command`, `params`). |
| **`401 Unauthorized`** | Auth Failure | `Authorization: Bearer <key>` header missing or invalid key provided. |
| **`403 Forbidden`** | Schema Violation / Threat | Command unwhitelisted, parameter out of bounds, or threat pattern detected. |
| **`405 Method Not Allowed`** | Incorrect Method | Non-`POST` request method used (`GET`, `PUT`, `DELETE`). |
| **`502 Bad Gateway`** | Upstream Error | Destination `target_url` failed to respond or unreachable. |

---

## ❓ Troubleshooting

### Issue: `Authorization failed: Server misconfiguration`
- **Cause**: `GATE_API_KEY` is not defined in `.dev.vars` (local) or Cloudflare Secrets (production).
- **Fix**: Create `.dev.vars` containing `GATE_API_KEY=your-key` for local dev, or run `npx wrangler secret put GATE_API_KEY` for production.

### Issue: `Command 'xyz' is not whitelisted`
- **Cause**: The `command` name in the request body does not exist in `gate.config.json`.
- **Fix**: Add the command definition to `gate.config.json` under `commands`.

### Issue: `fetch failed` during integration tests
- **Cause**: Local dev server is not running on `http://localhost:8787`.
- **Fix**: Run `npm run dev` in a separate terminal before executing `npm run test`.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](./LICENSE) for details.

---

<div align="center">

Maintained by **[Dectrax](https://www.dectrax.com)** — Smart Building & PropTech Infrastructure Security.

</div>
