import { parseIPv4, validateOutboundUrl } from "../security/ssrf";
import type {
  DentiGridIndicator,
  EnforcementDecision,
  Env,
  GateConfig,
  LocalIntelCache,
} from "../types";
import { logStructuredEvent } from "../types";

const MAX_INDICATORS = 10_000;
const INTEL_TIMEOUT_MS = 3_000;
const KV_SNAPSHOT_KEY = "intel_snapshot";
const KV_REFRESH_INTERVAL_MS = 60_000;
const DEFAULT_TTL_MS = 7 * 86_400_000;

let lastKvCheckAt = 0;

export const localIntelCache: LocalIntelCache = {
  last_updated: null,
  last_sync_status: "NOT_SYNCED",
  indicators: new Map<string, DentiGridIndicator>(),
};

export function resetIntelCache(): void {
  localIntelCache.last_updated = null;
  localIntelCache.last_sync_status = "NOT_SYNCED";
  localIntelCache.last_error = undefined;
  localIntelCache.indicators.clear();
  lastKvCheckAt = 0;
}

function ipv4ToUint32(octets: [number, number, number, number]): number {
  return (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
}

export function isIpInCidr(ip: string, cidr: string): boolean {
  const parts = cidr.split("/");
  if (parts.length !== 2) return false;
  const prefix = Number(parts[1]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const ipOctets = parseIPv4(ip);
  const netOctets = parseIPv4(parts[0]);
  if (!ipOctets || !netOctets) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToUint32(ipOctets) & mask) === (ipv4ToUint32(netOctets) & mask);
}

function isValidIndicatorValue(value: string): boolean {
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value)) {
    return value.split(".").every((n) => Number(n) <= 255);
  }
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}\/(?:[0-9]|[1-2][0-9]|3[0-2])$/.test(value)) {
    const [addr] = value.split("/");
    return addr.split(".").every((n) => Number(n) <= 255);
  }
  if (value.includes(":") && /^[0-9a-fA-F:]+$/.test(value)) {
    return true;
  }
  return false;
}

function parseTextEdl(bodyText: string, now: number): Map<string, DentiGridIndicator> {
  const map = new Map<string, DentiGridIndicator>();
  const lines = bodyText.split(/\r?\n/);
  for (const rawLine of lines) {
    if (map.size >= MAX_INDICATORS) break;
    const line = rawLine.split("#")[0].trim();
    if (!line || !isValidIndicatorValue(line)) continue;
    const isCidr = line.includes("/");
    map.set(line, {
      indicator: line,
      indicator_type: isCidr ? "cidr" : line.includes(":") ? "ipv6" : "ipv4",
      threat_score: 90,
      confidence: 0.95,
      reason: "Matched EDL threat feed",
      source: "edl-feed",
      first_seen: new Date(now).toISOString(),
      last_seen: new Date(now).toISOString(),
      expires_at: new Date(now + DEFAULT_TTL_MS).toISOString(),
      recommended_action: "block",
    });
  }
  return map;
}

function parseJsonFeed(data: unknown, now: number): Map<string, DentiGridIndicator> {
  let rawList: unknown[] = [];
  if (Array.isArray(data)) {
    rawList = data;
  } else if (typeof data === "object" && data !== null) {
    const obj = data as Record<string, unknown>;
    if (Array.isArray(obj.records)) rawList = obj.records;
    else if (Array.isArray(obj.indicators)) rawList = obj.indicators;
    else if (obj.ip || obj.indicator) rawList = [obj];
  }

  const reconciled = new Map<string, DentiGridIndicator>();
  for (const entry of rawList) {
    if (reconciled.size >= MAX_INDICATORS) break;
    if (typeof entry !== "object" || entry === null) continue;
    const item = entry as Record<string, unknown>;
    const indicatorStr = String(item.indicator ?? item.ip ?? "").trim();
    if (!indicatorStr || !isValidIndicatorValue(indicatorStr)) continue;

    const threatScore =
      typeof item.threat_score === "number" && Number.isFinite(item.threat_score)
        ? item.threat_score
        : typeof item.reputation_score === "number" && Number.isFinite(item.reputation_score)
        ? item.reputation_score
        : 85;
    const confidence =
      typeof item.confidence === "number" && Number.isFinite(item.confidence)
        ? item.confidence
        : 0.95;
    const indicatorType =
      item.indicator_type === "ipv4" ||
      item.indicator_type === "ipv6" ||
      item.indicator_type === "cidr" ||
      item.indicator_type === "domain"
        ? item.indicator_type
        : indicatorStr.includes("/")
        ? "cidr"
        : indicatorStr.includes(":")
        ? "ipv6"
        : "ipv4";
    const recommendedAction =
      item.recommended_action === "block" ||
      item.recommended_action === "allow" ||
      item.recommended_action === "log-only"
        ? item.recommended_action
        : threatScore >= 70
        ? "block"
        : "allow";

    const parsedObj: DentiGridIndicator = {
      indicator: indicatorStr,
      indicator_type: indicatorType,
      threat_score: threatScore,
      confidence,
      reason:
        typeof item.reason === "string"
          ? item.reason
          : typeof item.ai_explanation === "string"
          ? item.ai_explanation
          : "Threat intelligence match",
      source: typeof item.source === "string" ? item.source : "dentigrid",
      first_seen:
        typeof item.first_seen === "string" ? item.first_seen : new Date(now - 86_400_000).toISOString(),
      last_seen: typeof item.last_seen === "string" ? item.last_seen : new Date(now).toISOString(),
      expires_at:
        typeof item.expires_at === "string"
          ? item.expires_at
          : new Date(now + DEFAULT_TTL_MS).toISOString(),
      recommended_action: recommendedAction,
    };

    const existing = reconciled.get(indicatorStr);
    if (!existing || existing.threat_score <= threatScore) {
      reconciled.set(indicatorStr, parsedObj);
    }
  }

  return reconciled;
}

export async function hydrateIntelFromKv(env?: Env): Promise<void> {
  if (!env?.GATE_KV) return;
  const now = Date.now();
  if (localIntelCache.indicators.size > 0 && now - lastKvCheckAt < KV_REFRESH_INTERVAL_MS) {
    return;
  }
  lastKvCheckAt = now;
  try {
    const snapshot = await env.GATE_KV.get(KV_SNAPSHOT_KEY);
    if (!snapshot) return;
    const parsed = JSON.parse(snapshot) as {
      updated_at?: string;
      indicators?: DentiGridIndicator[];
    };
    if (!Array.isArray(parsed.indicators)) return;
    // Skip rebuilding map if warm isolate already has the same snapshot version
    if (
      localIntelCache.indicators.size > 0 &&
      parsed.updated_at &&
      parsed.updated_at === localIntelCache.last_updated
    ) {
      return;
    }
    const next = new Map<string, DentiGridIndicator>();
    for (const ind of parsed.indicators) {
      if (ind && typeof ind.indicator === "string" && isValidIndicatorValue(ind.indicator)) {
        next.set(ind.indicator, ind);
      }
    }
    localIntelCache.indicators = next;
    localIntelCache.last_updated = parsed.updated_at ?? null;
    localIntelCache.last_sync_status = "SUCCESS";
  } catch (err) {
    console.warn(
      "[GATE] Failed to hydrate intel snapshot from KV",
      err instanceof Error ? err.message : "unknown error"
    );
  }
}

/**
 * Opt-in threat feed sync supporting both DentiGrid JSON feeds and plain-text EDLs
 * (e.g. https://api.grid.dectrax.com/v1/edl/community.txt).
 * Never phones home unless DENTIGRID_API_URL or config.dentigrid_intel.feed_url is set.
 */
export async function syncDentiGridIntelligence(
  env?: Env,
  config?: GateConfig
): Promise<{ success: boolean; count: number; skipped?: boolean; error?: string }> {
  const intelConfig = config?.dentigrid_intel;
  if (intelConfig && intelConfig.enabled === false) {
    return { success: true, count: localIntelCache.indicators.size, skipped: true };
  }

  const feedUrl = (env?.DENTIGRID_API_URL || intelConfig?.feed_url || "").trim();
  if (!feedUrl) {
    localIntelCache.last_sync_status = "SKIPPED";
    return { success: true, count: localIntelCache.indicators.size, skipped: true };
  }

  const urlCheck = validateOutboundUrl(feedUrl, {
    allowHttp: Boolean(config?.allow_http_upstreams),
  });
  if (!urlCheck.valid || !urlCheck.url) {
    const err = urlCheck.error || "SSRF Protection: invalid feed URL";
    logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err });
    localIntelCache.last_sync_status = "FAILED";
    localIntelCache.last_error = err;
    return { success: false, count: localIntelCache.indicators.size, error: err };
  }

  const apiToken = (env?.DENTIGRID_FEED_TOKEN || "").trim();
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), INTEL_TIMEOUT_MS);

  try {
    const headers: Record<string, string> = {
      Accept: "application/json, text/plain;q=0.9",
      "User-Agent": "GATE-Edge-Gateway/2.0.0",
    };

    if (apiToken) {
      const bare = apiToken.replace(/^Bearer\s+/i, "").trim();
      headers["Authorization"] = `Bearer ${bare}`;
      headers["X-Feed-Token"] = bare;
    }

    const response = await fetch(urlCheck.url.toString(), {
      method: "GET",
      headers,
      redirect: "manual",
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (response.status >= 300 && response.status < 400) {
      const err = `Feed redirect refused (${response.status}) for SSRF safety`;
      logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err, status: response.status });
      localIntelCache.last_sync_status = "FAILED";
      localIntelCache.last_error = err;
      return { success: false, count: localIntelCache.indicators.size, error: err };
    }

    if (!response.ok) {
      const err = `Threat feed returned HTTP ${response.status}`;
      logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err, status: response.status });
      localIntelCache.last_sync_status = "FAILED";
      localIntelCache.last_error = err;
      return { success: false, count: localIntelCache.indicators.size, error: err };
    }

    const bodyText = await response.text();
    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    const now = Date.now();
    let reconciled: Map<string, DentiGridIndicator>;

    if (contentType.includes("text/plain") || (!contentType.includes("json") && !bodyText.trimStart().startsWith("{") && !bodyText.trimStart().startsWith("["))) {
      reconciled = parseTextEdl(bodyText, now);
    } else {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        const err = "Threat feed response is malformed JSON";
        logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err });
        localIntelCache.last_sync_status = "FAILED";
        localIntelCache.last_error = err;
        return { success: false, count: localIntelCache.indicators.size, error: err };
      }
      reconciled = parseJsonFeed(parsed, now);
    }

    const updatedAt = new Date(now).toISOString();
    localIntelCache.indicators = reconciled;
    localIntelCache.last_updated = updatedAt;
    localIntelCache.last_sync_status = "SUCCESS";
    localIntelCache.last_error = undefined;

    if (env?.GATE_KV) {
      try {
        await env.GATE_KV.put(
          KV_SNAPSHOT_KEY,
          JSON.stringify({ updated_at: updatedAt, indicators: Array.from(reconciled.values()) })
        );
      } catch (kvErr) {
        console.warn(
          "[GATE] Failed to persist intel snapshot to KV",
          kvErr instanceof Error ? kvErr.message : "unknown error"
        );
      }
    }

    logStructuredEvent("INTELLIGENCE_UPDATE", {
      count: reconciled.size,
      updated_at: updatedAt,
    });

    return { success: true, count: reconciled.size };
  } catch (err) {
    clearTimeout(timeoutId);
    const message =
      err instanceof Error && err.name === "AbortError"
        ? "Threat feed request timed out (3s limit)"
        : err instanceof Error
        ? err.message
        : "Network error";
    logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: message });
    localIntelCache.last_sync_status = "FAILED";
    localIntelCache.last_error = message;
    return { success: false, count: localIntelCache.indicators.size, error: message };
  }
}

function findMatchingIndicator(clientIp: string): DentiGridIndicator | undefined {
  const exact = localIntelCache.indicators.get(clientIp);
  if (exact) return exact;

  for (const ind of localIntelCache.indicators.values()) {
    if (ind.indicator_type === "cidr" && isIpInCidr(clientIp, ind.indicator)) {
      return ind;
    }
  }
  return undefined;
}

export function evaluateDentiGridEnforcement(
  clientIp: string,
  env?: Env,
  config?: GateConfig
): EnforcementDecision {
  const intelConfig = config?.dentigrid_intel;
  const isEnabled = intelConfig?.enabled ?? Boolean(env?.DENTIGRID_API_URL);
  const enforcementMode =
    env?.DENTIGRID_ENFORCEMENT_MODE || intelConfig?.enforcement_mode || "enforce";
  const minThreatScore = intelConfig?.min_threat_score ?? 70;

  if (!isEnabled) {
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "Threat intelligence disabled",
      source_ip: clientIp,
    };
  }

  const allowlist = intelConfig?.allowlist ?? ["127.0.0.1", "::1"];
  if (allowlist.includes(clientIp)) {
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "Local allowlist override",
      source_ip: clientIp,
    };
  }

  const blocklist = intelConfig?.blocklist ?? [];
  if (blocklist.includes(clientIp)) {
    const indicator: DentiGridIndicator = {
      indicator: clientIp,
      indicator_type: clientIp.includes(":") ? "ipv6" : "ipv4",
      threat_score: 100,
      confidence: 1,
      reason: "Matched local blocklist",
      source: "local-blocklist",
      first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(),
      expires_at: new Date(Date.now() + 365 * 86_400_000).toISOString(),
      recommended_action: "block",
    };
    logStructuredEvent("REQUEST_BLOCKED", {
      source_ip: clientIp,
      source: "local-blocklist",
      reason: indicator.reason,
    });
    return {
      action: "BLOCK",
      mode: enforcementMode,
      reason: indicator.reason,
      source_ip: clientIp,
      indicator,
    };
  }

  const indicator = findMatchingIndicator(clientIp);
  if (!indicator) {
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "No indicator match",
      source_ip: clientIp,
    };
  }

  const expiresAt = Date.parse(indicator.expires_at);
  if (!Number.isNaN(expiresAt) && Date.now() > expiresAt) {
    logStructuredEvent("INDICATOR_EXPIRED", {
      source_ip: clientIp,
      indicator: indicator.indicator,
      expires_at: indicator.expires_at,
    });
    localIntelCache.indicators.delete(indicator.indicator);
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "Indicator expired",
      source_ip: clientIp,
    };
  }

  logStructuredEvent("INDICATOR_MATCH", {
    source_ip: clientIp,
    threat_score: indicator.threat_score,
    confidence: indicator.confidence,
    recommended_action: indicator.recommended_action,
  });

  if (indicator.recommended_action === "block" && indicator.threat_score >= minThreatScore) {
    logStructuredEvent("REQUEST_BLOCKED", {
      source_ip: clientIp,
      indicator: indicator.indicator,
      source: indicator.source,
      reason: indicator.reason,
      threat_score: indicator.threat_score,
    });
    return {
      action: "BLOCK",
      mode: enforcementMode,
      reason: indicator.reason,
      source_ip: clientIp,
      indicator,
    };
  }

  return {
    action: "ALLOW",
    mode: enforcementMode,
    reason: "Below threshold or allowed",
    source_ip: clientIp,
  };
}
