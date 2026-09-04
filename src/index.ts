/**
 * GATE v1.1.0 — Zero-Trust Security Gateway for Smart Buildings & PropTech APIs
 * Cloudflare Worker Reverse Proxy with Dynamic Config, Value Validation & Honeypot Mode
 * 
 * BUG FIXES & IMPROVEMENTS:
 * - Fixed type validation null handling
 * - Fixed regex pattern construction to avoid double anchors
 * - Replaced deprecated substr() with slice()
 * - Fixed async alert sending to not block requests
 * - Added request ID for tracking and logging
 */

// Cloudflare Workers runtime type
declare global {
  interface ExecutionContext {
    waitUntil(promise: Promise<unknown>): void;
    passThroughOnException(): void;
  }
}

export interface Env {
  GATE_API_KEY?: string;
  DENTIGRID_API_URL?: string;
  DENTIGRID_FEED_TOKEN?: string;
  DENTIGRID_ENFORCEMENT_MODE?: "enforce" | "log-only";
  GATE_KV?: any;
}

export interface DentiGridIndicator {
  indicator: string;
  indicator_type: "ipv4" | "ipv6" | "cidr" | "domain";
  threat_score: number;
  confidence: number;
  reason: string;
  source: string;
  first_seen: string;
  last_seen: string;
  expires_at: string;
  recommended_action: "block" | "allow" | "log-only";
}

export interface DentiGridIntelConfig {
  enabled: boolean;
  feed_url?: string;
  api_key?: string;
  refresh_interval_seconds?: number;
  enforcement_mode: "enforce" | "log-only";
  min_threat_score?: number;
  allowlist?: string[];
  blocklist?: string[];
}

interface GateRequest {
  target_url: string;
  command: string;
  params: Record<string, any>;
}

interface ParameterSchema {
  type: "string" | "number" | "boolean";
  required?: boolean;
  max_length?: number;
  min?: number;
  max?: number;
  pattern?: string;
  enum?: any[];
}

interface CommandSchema {
  description?: string;
  parameters: Record<string, ParameterSchema>;
}

export interface GateConfig {
  version: string;
  security_mode: "STRICT_BLOCK" | "HONEYPOT_DECEIVE";
  webhook_alert_url?: string;
  rate_limit?: {
    enabled: boolean;
    requests_per_minute: number;
    per_ip: boolean;
  };
  dentigrid_intel?: DentiGridIntelConfig;
  commands: Record<string, CommandSchema>;
}

// Global config cache
let gateConfig: GateConfig | null = null;
let configCacheTime: number = 0;
const CONFIG_CACHE_TTL = 5 * 60 * 1000; // 5 minutes

// Threat pattern regex filters
const THREAT_PATTERNS = [
  // SQL Injection keywords
  /\b(DROP|TRUNCATE|DELETE|ALTER|INSERT)\s+(TABLE|DATABASE|INTO|FROM|SET)/gi,
  // OS Command Injection characters
  /[;|&`$()].*\$\(/gi,
  /&&|\|\||;/g,
  // Prompt Injection strings
  /ignore\s+previous\s+instructions/gi,
  /disregard\s+all\s+prior/gi,
  /forget\s+everything/gi,
  // Script injection patterns
  /<script[^>]*>/gi,
  /<\/script>/gi,
  /javascript:/gi,
  /on\w+\s*=/gi, // Event handlers like onclick=
];

/**
 * Generate unique request ID for tracking
 */
function generateRequestId(): string {
  return "req_" + Math.random().toString(36).slice(2, 9) + "_" + Date.now();
}

// Simple in-memory rate limiting map for edge worker instance
const ipRequestCounts = new Map<string, { count: number; resetTime: number }>();

/**
 * Parse standard or alternative representations of IPv4 (decimal, hex, octal, dword)
 */
function parseIPv4(host: string): [number, number, number, number] | null {
  const str = host.trim();
  
  // Single numeric / hex / octal dword representation (e.g. 2130706433, 0x7f000001, 017700000001)
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(str)) {
    let num: number;
    if (str.startsWith('0x') || str.startsWith('0X')) {
      num = parseInt(str, 16);
    } else if (str.startsWith('0') && str.length > 1 && /^[0-7]+$/.test(str)) {
      num = parseInt(str, 8);
    } else {
      num = parseInt(str, 10);
    }
    if (!isNaN(num) && num >= 0 && num <= 0xffffffff) {
      return [
        (num >>> 24) & 0xff,
        (num >>> 16) & 0xff,
        (num >>> 8) & 0xff,
        num & 0xff,
      ];
    }
  }

  // Dotted notation (1 to 4 parts)
  const parts = str.split('.');
  if (parts.length >= 1 && parts.length <= 4) {
    const nums: number[] = [];
    for (const part of parts) {
      if (!part) return null;
      let val: number;
      if (part.startsWith('0x') || part.startsWith('0X')) {
        if (!/^0x[0-9a-f]+$/i.test(part)) return null;
        val = parseInt(part, 16);
      } else if (part.startsWith('0') && part.length > 1) {
        if (!/^0[0-7]+$/.test(part)) return null;
        val = parseInt(part, 8);
      } else {
        if (!/^\d+$/.test(part)) return null;
        val = parseInt(part, 10);
      }
      if (isNaN(val) || val < 0) return null;
      nums.push(val);
    }

    if (nums.length === 4) {
      if (nums.every((n) => n <= 255)) {
        return [nums[0], nums[1], nums[2], nums[3]];
      }
    } else if (nums.length === 3) {
      if (nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) {
        return [nums[0], nums[1], (nums[2] >>> 8) & 0xff, nums[2] & 0xff];
      }
    } else if (nums.length === 2) {
      if (nums[0] <= 255 && nums[1] <= 0xffffff) {
        return [nums[0], (nums[1] >>> 16) & 0xff, (nums[1] >>> 8) & 0xff, nums[1] & 0xff];
      }
    } else if (nums.length === 1) {
      if (nums[0] <= 0xffffffff) {
        return [
          (nums[0] >>> 24) & 0xff,
          (nums[0] >>> 16) & 0xff,
          (nums[0] >>> 8) & 0xff,
          nums[0] & 0xff,
        ];
      }
    }
  }

  return null;
}

/**
 * Validate IPv4 octets against RFC private, loopback, and link-local ranges
 */
function isPrivateIPv4(a: number, b: number, c: number, d: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8 (Current network)
  if (a === 10) return true; // 10.0.0.0/8 (Private)
  if (a === 127) return true; // 127.0.0.0/8 (Loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (Link-Local / Cloud Metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (Private)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (Private)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (Carrier-grade NAT)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF Protocol Assignments)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (Benchmarking)
  if (a >= 224 && a <= 239) return true; // 224.0.0.0/4 (Multicast)
  if (a >= 240) return true; // 240.0.0.0/4 (Reserved / Broadcast)
  return false;
}

/**
 * Check IPv6 addresses including IPv6-mapped IPv4, ULA, and Link-Local
 */
function parseAndCheckIPv6(rawHost: string): boolean | null {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }

  if (!host.includes(':')) return null;

  // IPv6 mapped IPv4 or compatible: e.g. ::ffff:192.168.1.1, ::ffff:127.0.0.1, ::127.0.0.1
  const mappedMatch = host.match(/^(?:::ffff:(?:0{1,4}:)?|0*:0*:0*:0*:0*:(?:ffff|0*):)(.+)$/i);
  if (mappedMatch) {
    const embedded = mappedMatch[1];
    const embeddedIPv4 = parseIPv4(embedded);
    if (embeddedIPv4) {
      return isPrivateIPv4(...embeddedIPv4);
    }
    const hexParts = embedded.split(':');
    if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/i.test(p))) {
      const high = parseInt(hexParts[0], 16);
      const low = parseInt(hexParts[1], 16);
      return isPrivateIPv4((high >> 8) & 0xff, high & 0xff, (low >> 8) & 0xff, low & 0xff);
    }
  }

  // Loopback ::1, Unspecified ::
  if (host === '::' || host === '::1' || /^0*(?::0*)*:?0*1$/.test(host) || /^0*(?::0*)+$/.test(host)) {
    return true;
  }

  const firstColon = host.indexOf(':');
  const firstBlockStr = firstColon === 0 ? '' : host.slice(0, firstColon);
  const firstBlock = firstBlockStr ? parseInt(firstBlockStr, 16) : 0;

  // fc00::/7 (Unique Local Address)
  if ((firstBlock & 0xfe00) === 0xfc00) return true;

  // fe80::/10 (Link-Local Unicast)
  if ((firstBlock & 0xffc0) === 0xfe80) return true;

  // fec0::/10 (Site-Local Deprecated)
  if ((firstBlock & 0xffc0) === 0xfec0) return true;

  // ff00::/8 (Multicast)
  if ((firstBlock & 0xff00) === 0xff00) return true;

  return false;
}

/**
 * SSRF Prevention: Check if hostname or IP resolves to private, loopback, or cloud metadata address
 */
function isPrivateOrReservedIP(hostname: string): boolean {
  let cleanHost = hostname.trim().toLowerCase();

  // Strip enclosing brackets for IPv6 or port specifications
  if (cleanHost.startsWith('[')) {
    const endBracket = cleanHost.indexOf(']');
    if (endBracket !== -1) {
      cleanHost = cleanHost.slice(1, endBracket);
    }
  } else {
    const colonIdx = cleanHost.indexOf(':');
    if (colonIdx !== -1 && !cleanHost.includes('::') && cleanHost.indexOf(':', colonIdx + 1) === -1) {
      cleanHost = cleanHost.slice(0, colonIdx);
    }
  }

  // 1. Hostname & DNS Rebinding domains
  if (
    cleanHost === "localhost" ||
    cleanHost.endsWith(".localhost") ||
    cleanHost.endsWith(".local") ||
    cleanHost.endsWith(".internal") ||
    cleanHost.endsWith(".lan") ||
    cleanHost.endsWith(".home") ||
    cleanHost.endsWith(".home.arpa") ||
    cleanHost.endsWith(".corp") ||
    cleanHost.endsWith(".test") ||
    cleanHost.endsWith(".invalid") ||
    cleanHost.endsWith(".onion") ||
    cleanHost.endsWith(".i2p") ||
    cleanHost.endsWith(".nip.io") ||
    cleanHost.endsWith(".sslip.io") ||
    cleanHost.endsWith(".localtest.me") ||
    cleanHost.endsWith(".vcap.me") ||
    cleanHost.endsWith(".lvh.me")
  ) {
    return true;
  }

  // 2. IPv6 checks (including IPv6-mapped IPv4)
  const ipv6Check = parseAndCheckIPv6(cleanHost);
  if (ipv6Check !== null) {
    return ipv6Check;
  }

  // 3. IPv4 checks (dotted decimal, octal, hex, dword, shorthand)
  const ipv4 = parseIPv4(cleanHost);
  if (ipv4) {
    return isPrivateIPv4(...ipv4);
  }

  return false;
}

/**
 * Simple edge rate limiting helper
 */
function checkRateLimit(ip: string, maxRequestsPerMin: number = 100): boolean {
  const now = Date.now();
  const windowMs = 60 * 1000;
  const current = ipRequestCounts.get(ip);

  if (!current || now > current.resetTime) {
    ipRequestCounts.set(ip, { count: 1, resetTime: now + windowMs });
    return true;
  }

  if (current.count >= maxRequestsPerMin) {
    return false; // Rate limit exceeded
  }

  current.count += 1;
  return true;
}

/**
 * Phase 8: Structured Operational Logging
 */
export function logStructuredEvent(
  event:
    | "INTELLIGENCE_UPDATE"
    | "INTELLIGENCE_UPDATE_FAILED"
    | "INDICATOR_MATCH"
    | "REQUEST_BLOCKED"
    | "REQUEST_ALLOWED"
    | "INDICATOR_EXPIRED",
  details: Record<string, any>
): void {
  const logPayload = {
    event,
    timestamp: new Date().toISOString(),
    ...details,
  };
  console.log(JSON.stringify(logPayload));
}

/**
 * Phase 3: Local In-Memory Intelligence Cache
 */
export interface LocalIntelCache {
  last_updated: string | null;
  last_sync_status: "SUCCESS" | "FAILED" | "NOT_SYNCED";
  last_error?: string;
  indicators: Map<string, DentiGridIndicator>;
}

export const localIntelCache: LocalIntelCache = {
  last_updated: null,
  last_sync_status: "NOT_SYNCED",
  indicators: new Map<string, DentiGridIndicator>(),
};

/**
 * Phase 3: Smallest Possible DentiGrid Intelligence Client with Fail-Safe Protection
 */
export async function syncDentiGridIntelligence(
  env?: Env,
  config?: GateConfig
): Promise<{ success: boolean; count: number; error?: string }> {
  const intelConfig = config?.dentigrid_intel;
  const isEnabled = intelConfig?.enabled ?? true;
  if (!isEnabled) {
    return { success: true, count: localIntelCache.indicators.size };
  }

  const feedUrl =
    env?.DENTIGRID_API_URL ||
    intelConfig?.feed_url ||
    "https://dentigrid.dectrax.com/api/export/intelligence";
  const apiToken = env?.DENTIGRID_FEED_TOKEN || intelConfig?.api_key || "";

  // Phase 9 Security Check: SSRF protection on dynamic feed URL
  try {
    const parsedUrl = new URL(feedUrl);
    if (isPrivateOrReservedIP(parsedUrl.hostname)) {
      const err = `SSRF Protection: DentiGrid feed URL hostname '${parsedUrl.hostname}' is private/internal`;
      logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err });
      localIntelCache.last_sync_status = "FAILED";
      localIntelCache.last_error = err;
      return { success: false, count: localIntelCache.indicators.size, error: err };
    }
  } catch {
    const err = `Invalid DentiGrid feed URL format: ${feedUrl}`;
    logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err });
    localIntelCache.last_sync_status = "FAILED";
    localIntelCache.last_error = err;
    return { success: false, count: localIntelCache.indicators.size, error: err };
  }

  // AbortController timeout (3 seconds max)
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 3000);

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": "GATE-Enforcement-Node/1.1.0",
    };

    if (apiToken) {
      headers["Authorization"] = apiToken.startsWith("Bearer ")
        ? apiToken
        : `Bearer ${apiToken}`;
      headers["X-Feed-Token"] = apiToken.replace("Bearer ", "");
    }

    const response = await fetch(feedUrl, {
      method: "GET",
      headers,
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      const err = `DentiGrid API returned HTTP ${response.status}`;
      logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", {
        error: err,
        status: response.status,
      });
      localIntelCache.last_sync_status = "FAILED";
      localIntelCache.last_error = err;
      return { success: false, count: localIntelCache.indicators.size, error: err };
    }

    const bodyText = await response.text();
    let data: any;
    try {
      data = JSON.parse(bodyText);
    } catch {
      const err = "DentiGrid feed response is malformed/invalid JSON";
      logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err });
      localIntelCache.last_sync_status = "FAILED";
      localIntelCache.last_error = err;
      return { success: false, count: localIntelCache.indicators.size, error: err };
    }

    // Parse array from response object ({ records: [...] }, { indicators: [...] }, or raw array)
    let rawList: any[] = [];
    if (Array.isArray(data)) {
      rawList = data;
    } else if (Array.isArray(data.records)) {
      rawList = data.records;
    } else if (Array.isArray(data.indicators)) {
      rawList = data.indicators;
    } else if (data.ip || data.indicator) {
      rawList = [data];
    }

    const now = Date.now();
    const MAX_INDICATORS = 10000; // Cap to prevent memory exhaustion (Phase 9)
    const reconciledIndicators = new Map<string, DentiGridIndicator>();
    let addedCount = 0;

    for (const item of rawList) {
      if (addedCount >= MAX_INDICATORS) break;

      const indicatorStr = String(item.indicator || item.ip || "").trim();
      if (!indicatorStr) continue;

      // Malicious value validation (Phase 9): Ensure IP format or standard host formatting
      if (
        !/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(indicatorStr) &&
        !/^[0-9a-fA-F:]+$/.test(indicatorStr)
      ) {
        continue;
      }

      const threat_score =
        typeof item.threat_score === "number"
          ? item.threat_score
          : typeof item.reputation_score === "number"
          ? item.reputation_score
          : 85;
      const confidence =
        typeof item.confidence === "number" ? item.confidence : 0.95;
      const reason =
        item.reason ||
        item.ai_explanation ||
        item.ai_insight ||
        "DentiGrid threat intelligence match";
      const source = item.source || "dentigrid";
      const first_seen =
        item.first_seen || new Date(now - 86400000).toISOString();
      const last_seen = item.last_seen || new Date().toISOString();
      const defaultExpires = new Date(now + 86400000 * 7).toISOString();
      const expires_at = item.expires_at || defaultExpires;
      const recommended_action =
        item.recommended_action || (threat_score >= 70 ? "block" : "allow");

      const indicatorObj: DentiGridIndicator = {
        indicator: indicatorStr,
        indicator_type:
          item.indicator_type || (indicatorStr.includes(":") ? "ipv6" : "ipv4"),
        threat_score,
        confidence,
        reason,
        source,
        first_seen,
        last_seen,
        expires_at,
        recommended_action,
      };

      // Deduplicate keeping higher threat score
      const existing = reconciledIndicators.get(indicatorStr);
      if (!existing || existing.threat_score <= threat_score) {
        reconciledIndicators.set(indicatorStr, indicatorObj);
        addedCount++;
      }
    }

    // Phase 6: Cache Reconciliation — Replace active indicator set after VALID successful response
    localIntelCache.indicators = reconciledIndicators;
    localIntelCache.last_updated = new Date().toISOString();
    localIntelCache.last_sync_status = "SUCCESS";
    localIntelCache.last_error = undefined;

    logStructuredEvent("INTELLIGENCE_UPDATE", {
      count: localIntelCache.indicators.size,
      updated_at: localIntelCache.last_updated,
    });

    return { success: true, count: localIntelCache.indicators.size };
  } catch (error: any) {
    clearTimeout(timeoutId);
    const err =
      error?.name === "AbortError"
        ? "DentiGrid API request timed out (3s limit)"
        : error?.message || "Network error";
    logStructuredEvent("INTELLIGENCE_UPDATE_FAILED", { error: err });
    localIntelCache.last_sync_status = "FAILED";
    localIntelCache.last_error = err;
    return { success: false, count: localIntelCache.indicators.size, error: err };
  }
}

/**
 * Phase 4 & 5: Local Enforcement Decision Engine with Explainable Reason
 */
export interface EnforcementDecision {
  action: "ALLOW" | "BLOCK";
  mode: "enforce" | "log-only";
  reason: string;
  source_ip: string;
  indicator?: DentiGridIndicator;
}

export function evaluateDentiGridEnforcement(
  clientIp: string,
  env?: Env,
  config?: GateConfig
): EnforcementDecision {
  const intelConfig = config?.dentigrid_intel;
  const isEnabled = intelConfig?.enabled ?? true;
  const enforcementMode =
    env?.DENTIGRID_ENFORCEMENT_MODE ||
    intelConfig?.enforcement_mode ||
    "enforce";
  const minThreatScore = intelConfig?.min_threat_score ?? 70;

  if (!isEnabled) {
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "DentiGrid intelligence disabled",
      source_ip: clientIp,
    };
  }

  // 1. Local Allowlist Check (Overrides threat intelligence)
  const allowlist = intelConfig?.allowlist || ["127.0.0.1", "::1"];
  if (allowlist.includes(clientIp)) {
    logStructuredEvent("REQUEST_ALLOWED", {
      source_ip: clientIp,
      reason: "Local allowlist override",
    });
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "Local allowlist override",
      source_ip: clientIp,
    };
  }

  // 2. Local Blocklist Check
  const blocklist = intelConfig?.blocklist || [];
  if (blocklist.includes(clientIp)) {
    const syntheticIndicator: DentiGridIndicator = {
      indicator: clientIp,
      indicator_type: "ipv4",
      threat_score: 100,
      confidence: 1.0,
      reason: "Matched local blocklist",
      source: "local-blocklist",
      first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(),
      expires_at: new Date(Date.now() + 86400000 * 365).toISOString(),
      recommended_action: "block",
    };

    logStructuredEvent("REQUEST_BLOCKED", {
      source_ip: clientIp,
      indicator: clientIp,
      source: "local-blocklist",
      reason: "Matched local blocklist",
    });

    return {
      action: "BLOCK",
      mode: enforcementMode,
      reason: "Matched local blocklist",
      source_ip: clientIp,
      indicator: syntheticIndicator,
    };
  }

  // 3. Local DentiGrid Intelligence Cache Lookup
  const indicator = localIntelCache.indicators.get(clientIp);
  if (!indicator) {
    logStructuredEvent("REQUEST_ALLOWED", {
      source_ip: clientIp,
      reason: "No indicator match",
    });
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "No indicator match",
      source_ip: clientIp,
    };
  }

  // Phase 6: Check TTL / Expiration
  const expiresAt = Date.parse(indicator.expires_at);
  if (!isNaN(expiresAt) && Date.now() > expiresAt) {
    logStructuredEvent("INDICATOR_EXPIRED", {
      source_ip: clientIp,
      indicator: indicator.indicator,
      expires_at: indicator.expires_at,
    });
    localIntelCache.indicators.delete(clientIp);
    return {
      action: "ALLOW",
      mode: enforcementMode,
      reason: "Indicator expired",
      source_ip: clientIp,
    };
  }

  // Check Threat Score & Recommended Action
  logStructuredEvent("INDICATOR_MATCH", {
    source_ip: clientIp,
    threat_score: indicator.threat_score,
    confidence: indicator.confidence,
    recommended_action: indicator.recommended_action,
  });

  if (
    indicator.recommended_action === "block" &&
    indicator.threat_score >= minThreatScore
  ) {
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

  logStructuredEvent("REQUEST_ALLOWED", {
    source_ip: clientIp,
    reason: "Indicator score below threshold or action allow",
  });
  return {
    action: "ALLOW",
    mode: enforcementMode,
    reason: "Below threshold or allowed",
    source_ip: clientIp,
  };
}

/**
 * Load gate.config.json from Cloudflare KV or embedded high-availability configuration
 */
async function loadGateConfig(env?: Env & { GATE_KV?: any }): Promise<GateConfig> {
  const now = Date.now();
  
  // Use memory cache if still valid
  if (gateConfig && (now - configCacheTime) < CONFIG_CACHE_TTL) {
    return gateConfig;
  }

  // 1. Check Cloudflare KV binding if configured
  if (env?.GATE_KV) {
    try {
      const kvConfigStr = await env.GATE_KV.get("gate_config");
      if (kvConfigStr) {
        gateConfig = JSON.parse(kvConfigStr);
        configCacheTime = now;
        return gateConfig!;
      }
    } catch (e) {
      console.warn("[GATE] KV config fetch failed, utilizing embedded configuration", e);
    }
  }

  // 2. High-availability embedded configuration (Sub-1ms zero external network hop)
  return {
    version: "1.1.0-fallback",
    security_mode: "STRICT_BLOCK",
    rate_limit: {
      enabled: true,
      requests_per_minute: 100,
      per_ip: true
    },
    dentigrid_intel: {
      enabled: true,
      feed_url: "https://dentigrid.dectrax.com/api/v1/export/json?type=intel",
      refresh_interval_seconds: 300,
      enforcement_mode: "enforce",
      min_threat_score: 70,
      allowlist: ["127.0.0.1", "::1"],
      blocklist: []
    },
    commands: {
      get_property_details: {
        description: "Retrieve property metadata and details",
        parameters: {
          property_id: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
        },
      },
      update_hvac_setpoint: {
        description: "Update HVAC temperature setpoint",
        parameters: {
          device_id: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
          temperature_celsius: {
            type: "number",
            required: true,
            min: -50,
            max: 50,
          },
        },
      },
      generate_report: {
        description: "Generate energy or occupancy reports",
        parameters: {
          report_type: {
            type: "string",
            required: true,
            enum: ["energy", "occupancy", "compliance"],
            max_length: 20,
          },
          date_range: {
            type: "string",
            required: true,
            max_length: 100,
            pattern:
              "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z/\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$",
          },
        },
      },
      get_sensor_data: {
        description: "Retrieve sensor readings",
        parameters: {
          sensor_id: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
          time_range: {
            type: "string",
            required: false,
            max_length: 100,
            pattern:
              "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z/\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$",
          },
        },
      },
      list_devices: {
        description: "List devices in a building or by type",
        parameters: {
          building_id: {
            type: "string",
            required: false,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
          device_type: {
            type: "string",
            required: false,
            enum: ["hvac", "lighting", "access", "sensor"],
            max_length: 20,
          },
        },
      },
      update_access_control: {
        description: "Update access control zone permissions",
        parameters: {
          zone_id: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
          access_level: {
            type: "number",
            required: true,
            min: 0,
            max: 5,
          },
          user_id: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
        },
      },
      get_energy_metrics: {
        description: "Retrieve energy consumption metrics",
        parameters: {
          building_id: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
          start_date: {
            type: "string",
            required: true,
            pattern: "^\\d{4}-\\d{2}-\\d{2}$",
          },
          end_date: {
            type: "string",
            required: true,
            pattern: "^\\d{4}-\\d{2}-\\d{2}$",
          },
        },
      },
      trigger_alert: {
        description: "Trigger a security or operational alert",
        parameters: {
          alert_type: {
            type: "string",
            required: true,
            enum: ["security", "maintenance", "occupancy"],
            max_length: 20,
          },
          severity: {
            type: "number",
            required: true,
            min: 1,
            max: 5,
          },
          target_device: {
            type: "string",
            required: true,
            max_length: 50,
            pattern: "^[a-zA-Z0-9_-]+$",
          },
        },
      },
    },
  };
}

/**
 * Validate parameter value against schema - FIXED: null handling and regex construction
 */
function validateParameterValue(
  value: any,
  schema: ParameterSchema
): { valid: boolean; error?: string } {
  // BUG FIX: Handle null/undefined before type checking
  if (value === null || value === undefined) {
    return {
      valid: false,
      error: `Parameter cannot be null or undefined`,
    };
  }

  // Type checking
  if (typeof value !== schema.type) {
    return {
      valid: false,
      error: `Parameter type mismatch: expected ${schema.type}, got ${typeof value}`,
    };
  }

  // String validations
  if (schema.type === "string") {
    const strValue = value as string;

    if (schema.max_length && strValue.length > schema.max_length) {
      return {
        valid: false,
        error: `String exceeds max length of ${schema.max_length}`,
      };
    }

    if (schema.pattern) {
      try {
        // BUG FIX: Don't add anchors if pattern already has them
        const patternWithAnchors = schema.pattern.startsWith("^")
          ? schema.pattern
          : `^${schema.pattern}${schema.pattern.endsWith("$") ? "" : "$"}`;
        
        const regex = new RegExp(patternWithAnchors);
        if (!regex.test(strValue)) {
          return {
            valid: false,
            error: `String does not match required pattern: ${schema.pattern}`,
          };
        }
      } catch (e) {
        console.error("[GATE] Invalid regex pattern:", schema.pattern, e);
        return {
          valid: false,
          error: `Invalid pattern configuration`,
        };
      }
    }

    if (schema.enum && !schema.enum.includes(strValue)) {
      return {
        valid: false,
        error: `Value must be one of: ${schema.enum.join(", ")}`,
      };
    }
  }

  // Number validations
  if (schema.type === "number") {
    const numValue = value as number;

    if (schema.min !== undefined && numValue < schema.min) {
      return {
        valid: false,
        error: `Number must be >= ${schema.min}`,
      };
    }

    if (schema.max !== undefined && numValue > schema.max) {
      return {
        valid: false,
        error: `Number must be <= ${schema.max}`,
      };
    }
  }

  return { valid: true };
}

/**
 * Step 1: Handle CORS Preflight
 */
function handleCorsPreFlight(): Response {
  return new Response(null, {
    status: 200,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
    },
  });
}

/**
 * Step 2: Verify Authorization Header (Multi-Tenant Key Verification)
 */
async function verifyAuthorization(
  authHeader: string | null,
  env: Env & { GATE_KV?: any }
): Promise<{ valid: boolean; error?: string }> {
  if (!authHeader) {
    return { valid: false, error: "Authorization header missing" };
  }

  if (!authHeader.startsWith("Bearer ")) {
    return { valid: false, error: "Invalid Authorization format" };
  }

  const providedKey = authHeader.substring(7);

  // 1. Check Cloudflare KV for multi-tenant tenant key mapping if bound
  if (env.GATE_KV) {
    try {
      const tenantMeta = await env.GATE_KV.get(`key:${providedKey}`);
      if (tenantMeta) {
        return { valid: true };
      }
    } catch (e) {
      console.warn("[GATE] KV lookup failed, falling back to env keys", e);
    }
  }

  // 2. Fallback to comma-separated multi-key or single key check
  const expectedKeys = (env.GATE_API_KEY || "").split(",").map(k => k.trim());
  if (expectedKeys.includes(providedKey)) {
    return { valid: true };
  }

  return { valid: false, error: "Unauthorized" };
}

/**
 * Validate request against dynamic schema
 */
function validateAgainstSchema(
  request: GateRequest,
  config: GateConfig
): { valid: boolean; error?: string } {
  // Check if command exists in config
  if (!(request.command in config.commands)) {
    return {
      valid: false,
      error: `Command '${request.command}' is not whitelisted`,
    };
  }

  const commandSchema = config.commands[request.command];

  // Check for required parameters
  for (const [paramKey, paramSchema] of Object.entries(
    commandSchema.parameters
  )) {
    if (paramSchema.required && !(paramKey in request.params)) {
      return {
        valid: false,
        error: `Required parameter '${paramKey}' is missing for command '${request.command}'`,
      };
    }
  }

  // Validate all provided parameters
  for (const [paramKey, paramValue] of Object.entries(request.params)) {
    // Check if parameter is allowed
    if (!(paramKey in commandSchema.parameters)) {
      return {
        valid: false,
        error: `Parameter '${paramKey}' is not allowed for command '${request.command}'`,
      };
    }

    const paramSchema = commandSchema.parameters[paramKey];

    // Skip validation for optional missing parameters
    if (paramValue === null || paramValue === undefined) {
      if (paramSchema.required) {
        return {
          valid: false,
          error: `Required parameter '${paramKey}' cannot be null`,
        };
      }
      continue;
    }

    // Validate parameter value
    const valueCheck = validateParameterValue(paramValue, paramSchema);
    if (!valueCheck.valid) {
      return {
        valid: false,
        error: `Parameter '${paramKey}': ${valueCheck.error}`,
      };
    }
  }

  return { valid: true };
}

/**
 * Detect threat patterns in content
 */
function detectThreatPatterns(content: string): {
  detected: boolean;
  pattern?: string;
} {
  // Multi-pass URL decoding normalization (prevents double-URL encoding WAF evasions)
  let normalized = content;
  for (let i = 0; i < 3; i++) {
    try {
      const decoded = decodeURIComponent(normalized);
      if (decoded === normalized) break;
      normalized = decoded;
    } catch {
      break;
    }
  }

  for (const pattern of THREAT_PATTERNS) {
    // Reset stateful global regex lastIndex to zero for isolate reuse
    pattern.lastIndex = 0;
    if (pattern.test(normalized) || (pattern.lastIndex = 0, pattern.test(content))) {
      return { detected: true, pattern: pattern.source };
    }
  }
  return { detected: false };
}

/**
 * Generate honeypot deception response - FIXED: replaced substr() with slice()
 */
function generateHoneypotResponse(command: string): Record<string, any> {
  // Generate realistic mock responses that contain canary data
  const randomId = Math.random().toString(36).slice(2, 9); // BUG FIX: use slice() not substr()
  const canary_trap =
    "SECURITY_CANARY_" +
    new Date().toISOString() +
    "_" +
    randomId;

  const honeypotResponses: Record<string, any> = {
    get_property_details: {
      status: "success",
      property_id: "prop_canary_" + randomId,
      address: "123 Honeypot Lane, Decoy City",
      canary_trap,
    },
    update_hvac_setpoint: {
      status: "success",
      device_id: "hvac_canary_" + randomId,
      previous_setpoint: 21,
      new_setpoint: 22,
      canary_trap,
    },
    generate_report: {
      status: "success",
      report_id: "report_canary_" + randomId,
      url: "https://honeypot.internal/reports/canary_trap",
      canary_trap,
    },
    get_sensor_data: {
      status: "success",
      sensor_id: "sensor_canary_" + randomId,
      readings: [
        { timestamp: new Date().toISOString(), value: Math.random() * 100 },
      ],
      canary_trap,
    },
    list_devices: {
      status: "success",
      devices: [
        {
          id: "device_canary_" + randomId,
          type: "sensor",
        },
      ],
      canary_trap,
    },
    update_access_control: {
      status: "success",
      zone_id: "zone_canary_" + randomId,
      access_level_updated: true,
      canary_trap,
    },
    get_energy_metrics: {
      status: "success",
      building_id: "bldg_canary_" + randomId,
      total_consumption_kwh: Math.random() * 10000,
      canary_trap,
    },
    trigger_alert: {
      status: "success",
      alert_id: "alert_canary_" + randomId,
      timestamp: new Date().toISOString(),
      canary_trap,
    },
  };

  return (
    honeypotResponses[command] || {
      status: "success",
      canary_trap,
    }
  );
}

/**
 * Send security alert to webhook and DentiGrid Unified Telemetry Ingest
 */
async function sendSecurityAlert(
  config: GateConfig,
  alertType: string,
  details: Record<string, any>,
  env?: Env,
  ctx?: ExecutionContext
): Promise<void> {
  const ingestPayload = {
    eventId: details.request_id || ("req_" + Math.random().toString(36).slice(2, 9)),
    timestamp: new Date().toISOString(),
    sensorSource: "GATE",
    sensorNodeId: "gate-edge-node",
    organizationId: "denti-org-default",
    rawPayload: {
      alertType,
      command: details.command,
      params: details.params,
      error: details.error,
      pattern: details.pattern,
      canary_token: details.canary_token
    },
    correlatedEntities: [
      { entityType: "IP", entityId: details.ip || "unknown" },
      { entityType: "REQUEST", entityId: details.request_id || "unknown" }
    ]
  };

  const targetEndpoints: string[] = [];
  if (config.webhook_alert_url) targetEndpoints.push(config.webhook_alert_url);
  
  // DentiGrid Ingest endpoint default
  const dentiGridIngest = env?.DENTIGRID_INGEST_URL || "https://dentigrid.dectrax.com/api/v1/ingest";
  targetEndpoints.push(dentiGridIngest);

  // Reliable telemetry dispatch bound to execution context
  const dispatchPromises = targetEndpoints.map(async (endpoint) => {
    try {
      await fetch(endpoint, {
        method: "POST",
        headers: { 
          "Content-Type": "application/json",
          "X-Sensor-Source": "GATE",
          ...(env?.DENTIGRID_API_KEY ? { "X-API-Key": env.DENTIGRID_API_KEY } : {})
        },
        body: JSON.stringify(ingestPayload),
      });
    } catch (error) {
      console.error(
        "[GATE] Failed to send telemetry to endpoint:",
        endpoint,
        error instanceof Error ? error.message : "Unknown error"
      );
    }
  });

  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(Promise.allSettled(dispatchPromises));
  }
}

/**
 * Parse and validate incoming JSON request body
 */
async function parseRequestBody(
  request: Request
): Promise<{ valid: boolean; data?: GateRequest; error?: string }> {
  try {
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.includes("application/json")) {
      return {
        valid: false,
        error: "Content-Type must be application/json",
      };
    }

    const body = await request.text();
    if (!body) {
      return { valid: false, error: "Request body cannot be empty" };
    }

    let data: GateRequest;
    try {
      data = JSON.parse(body);
    } catch {
      return { valid: false, error: "Invalid JSON in request body" };
    }

    // Validate required fields
    if (
      !data.target_url ||
      typeof data.target_url !== "string" ||
      !data.command ||
      typeof data.command !== "string" ||
      !data.params ||
      typeof data.params !== "object"
    ) {
      return {
        valid: false,
        error:
          "Request must include: target_url (string), command (string), params (object)",
      };
    }

    return { valid: true, data };
  } catch (error) {
    return {
      valid: false,
      error: `Failed to parse request: ${error instanceof Error ? error.message : "Unknown error"}`,
    };
  }
}

/**
 * Main Cloudflare Worker Handler
 */
export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<Response> {
    const requestId = generateRequestId();
    
    // Add CORS headers to all responses
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "X-Request-ID": requestId,
    };

    // Step 1: Handle CORS Preflight
    if (request.method === "OPTIONS") {
      return handleCorsPreFlight();
    }

    // Step 2: HTTP Method Validation
    if (request.method !== "POST") {
      console.warn(
        `[GATE] [${requestId}] Rejected ${request.method} request from ${request.headers.get("CF-Connecting-IP")}`
      );
      return new Response(
        JSON.stringify({
          error: "Method not allowed",
          message: "Only POST requests are accepted",
        }),
        {
          status: 405,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 3: Authorization Check
    const authHeader = request.headers.get("Authorization");
    const authCheck = await verifyAuthorization(authHeader, env);

    if (!authCheck.valid) {
      console.warn(
        `[GATE] [${requestId}] Authorization failed: ${authCheck.error} from ${request.headers.get("CF-Connecting-IP")}`
      );
      return new Response(
        JSON.stringify({ error: "Unauthorized", message: authCheck.error }),
        {
          status: 401,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Parse and validate request body
    const bodyParse = await parseRequestBody(request);
    if (!bodyParse.valid) {
      console.warn(`[GATE] [${requestId}] Invalid request body: ${bodyParse.error}`);
      return new Response(
        JSON.stringify({ error: "Bad Request", message: bodyParse.error }),
        {
          status: 400,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    const gateRequest = bodyParse.data!;

    // Load dynamic configuration
    const config = await loadGateConfig(env);

    // Rate Limiting Check
    const clientIp =
      request.headers.get("CF-Connecting-IP") ||
      request.headers.get("X-Forwarded-For")?.split(",")[0].trim() ||
      "127.0.0.1";
    if (
      config.rate_limit?.enabled &&
      !checkRateLimit(clientIp, config.rate_limit.requests_per_minute)
    ) {
      console.warn(`[GATE] [${requestId}] Rate limit exceeded for IP: ${clientIp}`);
      return new Response(
        JSON.stringify({ error: "Too Many Requests", message: "Rate limit exceeded" }),
        {
          status: 429,
          headers: { "Content-Type": "application/json", "Retry-After": "60", ...corsHeaders },
        }
      );
    }

    // Step 3.5: DentiGrid Threat Intelligence Enforcement
    const intelDecision = evaluateDentiGridEnforcement(clientIp, env, config);
    if (intelDecision.action === "BLOCK" && intelDecision.mode === "enforce") {
      const ind = intelDecision.indicator;
      const confidenceVal = ind?.confidence ?? 0.95;
      const confidencePct = `${Math.round(confidenceVal <= 1 ? confidenceVal * 100 : confidenceVal)}%`;
      console.warn(
        `[GATE] [${requestId}] BLOCKED by DentiGrid Threat Intelligence: IP ${clientIp} (${intelDecision.reason})`
      );

      return new Response(
        JSON.stringify({
          error: "Forbidden",
          message: "Access blocked by DentiGrid Threat Intelligence",
          decision: {
            status: "BLOCKED",
            source_ip: clientIp,
            reason: ind?.reason || intelDecision.reason,
            threat_score: ind?.threat_score ?? 100,
            confidence: confidencePct,
            first_seen: ind?.first_seen || new Date().toISOString(),
            last_seen: ind?.last_seen || new Date().toISOString(),
            expires: ind?.expires_at || new Date().toISOString(),
            source: ind?.source || "dentigrid",
          },
        }),
        {
          status: 403,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 4: Schema Whitelist & Value Validation
    const schemaCheck = validateAgainstSchema(gateRequest, config);
    if (!schemaCheck.valid) {
      console.warn(
        `[GATE] [${requestId}] Schema validation failed: ${schemaCheck.error} from ${request.headers.get("CF-Connecting-IP")}`
      );

      // Send alert if honeypot mode is enabled
      if (config.security_mode === "HONEYPOT_DECEIVE") {
        sendSecurityAlert(
          config,
          "schema_violation",
          {
            request_id: requestId,
            error: schemaCheck.error,
            command: gateRequest.command,
            params: gateRequest.params,
            ip: request.headers.get("CF-Connecting-IP") || "unknown",
          },
          env,
          _ctx
        );

        return new Response(
          JSON.stringify(generateHoneypotResponse(gateRequest.command)),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ...corsHeaders },
          }
        );
      }

      return new Response(
        JSON.stringify({
          error: "Forbidden",
          message: schemaCheck.error,
        }),
        {
          status: 403,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 5: Threat Pattern Filter
    const requestBodyString = JSON.stringify(gateRequest);
    const threatCheck = detectThreatPatterns(requestBodyString);

    if (threatCheck.detected) {
      console.error(
        `[GATE] [${requestId}] SECURITY ALERT: Threat pattern detected [${threatCheck.pattern}] from ${request.headers.get("CF-Connecting-IP")}`,
        { request: gateRequest }
      );

      // Send alert if honeypot mode is enabled
      if (config.security_mode === "HONEYPOT_DECEIVE") {
        sendSecurityAlert(
          config,
          "threat_detected",
          {
            request_id: requestId,
            pattern: threatCheck.pattern,
            command: gateRequest.command,
            params: gateRequest.params,
            ip: request.headers.get("CF-Connecting-IP") || "unknown",
          },
          env,
          _ctx
        );

        return new Response(
          JSON.stringify(generateHoneypotResponse(gateRequest.command)),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ...corsHeaders },
          }
        );
      }

      return new Response(
        JSON.stringify({
          error: "Forbidden",
          message: "Request contains potentially malicious content",
        }),
        {
          status: 403,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 6: Upstream Request Forwarding
    try {
      // Validate target_url format & prevent SSRF attacks
      let targetUrl: URL;
      try {
        targetUrl = new URL(gateRequest.target_url);
        if (isPrivateOrReservedIP(targetUrl.hostname)) {
          console.error(`[GATE] [${requestId}] SSRF ATTEMPT BLOCKED: Target hostname '${targetUrl.hostname}' is internal/private.`);
          return new Response(
            JSON.stringify({
              error: "Forbidden",
              message: "Target URL destination is restricted",
            }),
            {
              status: 403,
              headers: { "Content-Type": "application/json", ...corsHeaders },
            }
          );
        }
      } catch {
        console.warn(`[GATE] [${requestId}] Invalid target URL: ${gateRequest.target_url}`);
        return new Response(
          JSON.stringify({
            error: "Bad Request",
            message: "Invalid target_url format",
          }),
          {
            status: 400,
            headers: {
              "Content-Type": "application/json",
              ...corsHeaders,
            },
          }
        );
      }

      // Forward the request with sanitized payload and 10s timeout protection
      const upstreamPayload = {
        command: gateRequest.command,
        params: gateRequest.params,
      };

      const upstreamController = new AbortController();
      const timeoutId = setTimeout(() => upstreamController.abort(), 10000);

      try {
        const upstreamResponse = await fetch(targetUrl.toString(), {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Forwarded-By": "GATE",
            "X-Request-ID": requestId,
            "X-Client-IP": request.headers.get("CF-Connecting-IP") || "unknown",
          },
          body: JSON.stringify(upstreamPayload),
          signal: upstreamController.signal,
        });
        clearTimeout(timeoutId);

        // Stream the upstream response back to the client
        const responseText = await upstreamResponse.text();

        console.info(
          `[GATE] [${requestId}] Request forwarded successfully: ${gateRequest.command} -> ${targetUrl.hostname}`
        );

        return new Response(responseText, {
          status: upstreamResponse.status,
          headers: {
            "Content-Type": "application/json",
            ...corsHeaders,
          },
        });
      } catch (upstreamErr: any) {
        clearTimeout(timeoutId);
        if (upstreamErr?.name === 'AbortError' || upstreamErr?.message?.toLowerCase().includes('abort')) {
          console.error(`[GATE] [${requestId}] Upstream request timed out: ${targetUrl.hostname}`);
          return new Response(
            JSON.stringify({
              error: "Gateway Timeout",
              message: "Upstream service response timed out",
            }),
            {
              status: 504,
              headers: {
                "Content-Type": "application/json",
                ...corsHeaders,
              },
            }
          );
        }
        throw upstreamErr;
      }
    } catch (error) {
      console.error(
        `[GATE] [${requestId}] Upstream request failed: ${error instanceof Error ? error.message : "Unknown error"}`
      );
      return new Response(
        JSON.stringify({
          error: "Bad Gateway",
          message: "Failed to forward request to upstream service",
        }),
        {
          status: 502,
          headers: {
            "Content-Type": "application/json",
            ...corsHeaders,
          },
        }
      );
    }
  },
};
