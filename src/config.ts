import bundledConfig from "../gate.config.json";
import type { Env, GateConfig } from "./types";

const CONFIG_CACHE_TTL_MS = 5 * 60 * 1000;

let cachedConfig: GateConfig | null = null;
let cachedAt = 0;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isValidGateConfig(raw: unknown): raw is GateConfig {
  if (!isPlainObject(raw)) return false;
  if (typeof raw.version !== "string") return false;
  if (raw.security_mode !== "STRICT_BLOCK" && raw.security_mode !== "HONEYPOT_DECEIVE") {
    return false;
  }
  if (!isPlainObject(raw.commands)) return false;
  for (const cmd of Object.values(raw.commands)) {
    if (!isPlainObject(cmd) || !isPlainObject(cmd.parameters)) return false;
  }
  if (raw.routes !== undefined) {
    if (!Array.isArray(raw.routes)) return false;
    for (const rule of raw.routes) {
      if (
        !isPlainObject(rule) ||
        typeof rule.path_prefix !== "string" ||
        !rule.path_prefix.startsWith("/") ||
        typeof rule.upstream !== "string"
      ) {
        return false;
      }
    }
  }
  return true;
}

export function getBundledConfig(): GateConfig {
  return bundledConfig as GateConfig;
}

export function resetConfigCache(): void {
  cachedConfig = null;
  cachedAt = 0;
}

/**
 * Loads gate.config.json directly as the single source of truth,
 * with optional hot-reload from GATE_KV ("gate_config").
 */
export async function loadGateConfig(env?: Env): Promise<GateConfig> {
  const now = Date.now();
  if (cachedConfig && now - cachedAt < CONFIG_CACHE_TTL_MS) {
    return cachedConfig;
  }

  if (env?.GATE_KV) {
    try {
      const rawKv = await env.GATE_KV.get("gate_config");
      if (rawKv) {
        const parsed = JSON.parse(rawKv);
        if (isValidGateConfig(parsed)) {
          cachedConfig = parsed;
          cachedAt = now;
          return cachedConfig;
        }
        console.warn("[GATE] Invalid gate_config in KV; falling back to bundled gate.config.json");
      }
    } catch (err) {
      console.warn(
        "[GATE] KV config read failed; falling back to bundled gate.config.json",
        err instanceof Error ? err.message : "unknown error"
      );
    }
  }

  cachedConfig = getBundledConfig();
  cachedAt = now;
  return cachedConfig;
}
