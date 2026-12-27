import { validateOutboundUrl } from "../security/ssrf";
import type { Env, GateConfig } from "../types";
import { logStructuredEvent } from "../types";

const DISPATCH_TIMEOUT_MS = 3_000;

export async function computeHmacSha256(secret: string, payload: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface AlertDetails {
  request_id: string;
  alert_type: string;
  mode: "STRICT_BLOCK" | "HONEYPOT_DECEIVE";
  command?: string;
  error?: string;
  pattern?: string;
  correlation_token?: string;
  ip: string;
}

/**
 * Opt-in, SSRF-checked, HMAC-SHA256 signed telemetry dispatch.
 * Never phones home unless TELEMETRY_WEBHOOK_URL, config.webhook_alert_url,
 * or DENTIGRID_INGEST_URL is explicitly configured.
 */
export async function dispatchSecurityTelemetry(
  config: GateConfig,
  details: AlertDetails,
  env?: Env,
  ctx?: ExecutionContext
): Promise<void> {
  const rawTargets = [
    env?.TELEMETRY_WEBHOOK_URL?.trim(),
    config.webhook_alert_url?.trim(),
    env?.DENTIGRID_INGEST_URL?.trim(),
  ].filter((u): u is string => Boolean(u));

  const uniqueTargets = Array.from(new Set(rawTargets));
  if (uniqueTargets.length === 0) return;

  const payload = JSON.stringify({
    eventId: details.request_id,
    timestamp: new Date().toISOString(),
    sensorSource: "GATE",
    sensorNodeId: env?.GATE_NODE_ID || "gate-edge-node",
    organizationId: env?.TELEMETRY_ORG_ID || undefined,
    rawPayload: {
      alertType: details.alert_type,
      securityMode: details.mode,
      command: details.command,
      error: details.error,
      pattern: details.pattern,
      correlationToken: details.correlation_token,
    },
    correlatedEntities: [
      { entityType: "IP", entityId: details.ip },
      { entityType: "REQUEST", entityId: details.request_id },
    ],
  });

  const signature = env?.TELEMETRY_SIGNING_SECRET
    ? `sha256=${await computeHmacSha256(env.TELEMETRY_SIGNING_SECRET, payload)}`
    : undefined;

  const tasks = uniqueTargets.map(async (endpoint) => {
    const check = validateOutboundUrl(endpoint, {
      allowHttp: Boolean(config.allow_http_upstreams),
    });
    if (!check.valid || !check.url) {
      logStructuredEvent("TELEMETRY_DISPATCH_FAILED", {
        endpoint,
        error: check.error || "Invalid webhook URL",
      });
      return;
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), DISPATCH_TIMEOUT_MS);

    try {
      await fetch(check.url.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sensor-Source": "GATE",
          ...(signature ? { "X-Dectrax-Signature": signature } : {}),
          ...(env?.DENTIGRID_API_KEY ? { "X-API-Key": env.DENTIGRID_API_KEY } : {}),
        },
        body: payload,
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (err) {
      logStructuredEvent("TELEMETRY_DISPATCH_FAILED", {
        endpoint,
        error: err instanceof Error ? err.message : "Network error",
      });
    } finally {
      clearTimeout(timeoutId);
    }
  });

  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(Promise.allSettled(tasks));
  } else {
    await Promise.allSettled(tasks);
  }
}
