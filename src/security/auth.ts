import type { Env } from "../types";

export interface AuthResult {
  valid: boolean;
  status?: 401 | 503;
  error?: string;
}

/**
 * Constant-time UTF-8 string equality check (avoids timing side-channels).
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Normalize raw secret entries from GATE_API_KEY, stripping optional "Bearer "
 * prefix and rejecting empty entries so missing env vars ALWAYS fail closed.
 */
function parseConfiguredKeys(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((k) => k.trim().replace(/^Bearer\s+/i, "").trim())
    .filter((k) => k.length > 0);
}

/**
 * Fail-closed Bearer token verification supporting:
 * 1. Hashed KV keys (`key_sha256:<hex>`) — never stores raw keys in KV
 * 2. Constant-time comparison against env.GATE_API_KEY (single or comma-separated)
 */
export async function verifyAuthorization(
  authHeader: string | null,
  env: Env
): Promise<AuthResult> {
  const configuredKeys = parseConfiguredKeys(env.GATE_API_KEY);
  const hasKv = Boolean(env.GATE_KV);

  // Fail closed if neither env keys nor KV key store are configured
  if (configuredKeys.length === 0 && !hasKv) {
    return {
      valid: false,
      status: 503,
      error: "Gateway authentication is not configured (set GATE_API_KEY or bind GATE_KV)",
    };
  }

  if (!authHeader) {
    return { valid: false, status: 401, error: "Authorization header missing" };
  }

  if (!authHeader.startsWith("Bearer ")) {
    return { valid: false, status: 401, error: "Invalid Authorization format" };
  }

  const providedKey = authHeader.slice(7).trim();
  if (!providedKey) {
    return { valid: false, status: 401, error: "Bearer token cannot be empty" };
  }

  if (env.GATE_KV) {
    try {
      const hash = await sha256Hex(providedKey);
      const record = await env.GATE_KV.get(`key_sha256:${hash}`);
      if (record) {
        const trimmed = record.trim();
        if (trimmed.startsWith("{")) {
          try {
            const meta = JSON.parse(trimmed) as { active?: boolean; expires_at?: string };
            if (meta.active === false) {
              return { valid: false, status: 401, error: "API key has been revoked" };
            }
            if (meta.expires_at) {
              const expMs = Date.parse(meta.expires_at);
              if (!Number.isNaN(expMs) && Date.now() > expMs) {
                return { valid: false, status: 401, error: "API key has expired" };
              }
            }
          } catch {
            return { valid: false, status: 401, error: "Unauthorized" };
          }
        } else if (trimmed.toLowerCase() === "revoked" || trimmed === "0") {
          return { valid: false, status: 401, error: "API key has been revoked" };
        }
        return { valid: true };
      }
    } catch (err) {
      console.warn(
        "[GATE] KV key lookup failed; checking configured env keys",
        err instanceof Error ? err.message : "unknown error"
      );
    }
  }

  // Evaluate every configured key so early exit cannot leak key count/match position
  let matched = false;
  for (const candidate of configuredKeys) {
    if (timingSafeEqual(providedKey, candidate)) {
      matched = true;
    }
  }

  if (matched) {
    return { valid: true };
  }

  return { valid: false, status: 401, error: "Unauthorized" };
}
