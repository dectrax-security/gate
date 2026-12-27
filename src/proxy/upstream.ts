import { validateOutboundUrl } from "../security/ssrf";
import type { Env, GateConfig, RouteRule } from "../types";

const UPSTREAM_TIMEOUT_MS = 10_000;
const MAX_REDIRECT_HOPS = 3;

export function getAllowedUpstreams(env: Env, config: GateConfig): string[] {
  const fromConfig = config.allowed_upstreams ?? [];
  const fromEnv = (env.ALLOWED_UPSTREAMS || "")
    .split(",")
    .map((h) => h.trim())
    .filter((h) => h.length > 0);
  return Array.from(new Set([...fromConfig, ...fromEnv]));
}

export function buildCorsHeaders(
  request: Request,
  requestId: string,
  config?: GateConfig
): Record<string, string> {
  const configured = config?.cors_origins ?? [];
  const origin = request.headers.get("Origin");
  let allowOrigin = "";

  if (configured.includes("*")) {
    allowOrigin = "*";
  } else if (origin && configured.includes(origin)) {
    allowOrigin = origin;
  }

  const isWildcard = configured.includes("*");
  return {
    ...(allowOrigin ? { "Access-Control-Allow-Origin": allowOrigin } : {}),
    ...(!isWildcard && configured.length > 0 ? { Vary: "Origin" } : {}),
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "X-Request-ID": requestId,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  };
}

/**
 * Safely join a matched route path + query string onto its configured upstream origin.
 * Rejects protocol-relative paths (`//evil.com`) and origin-changing traversals.
 */
export function resolveRouteTarget(
  pathname: string,
  search: string,
  rule: RouteRule
): string | null {
  let base: URL;
  try {
    base = new URL(rule.upstream);
  } catch {
    return null;
  }

  let remainder = rule.strip_prefix ? pathname.slice(rule.path_prefix.length) : pathname;
  // Block protocol-relative //host confusion
  if (remainder.startsWith("//")) return null;
  if (!remainder.startsWith("/")) {
    remainder = `/${remainder}`;
  }
  if (remainder.startsWith("//")) return null;

  let resolved: URL;
  try {
    resolved = new URL(`${remainder}${search}`, base);
  } catch {
    return null;
  }

  if (resolved.origin !== base.origin) {
    return null;
  }

  return resolved.toString();
}

export function matchRouteRule(pathname: string, method: string, routes: RouteRule[]): RouteRule | null {
  const upperMethod = method.toUpperCase();
  for (const rule of routes) {
    if (!pathname.startsWith(rule.path_prefix)) continue;
    if (rule.methods && rule.methods.length > 0) {
      const allowed = rule.methods.map((m) => m.toUpperCase());
      if (!allowed.includes(upperMethod)) continue;
    }
    return rule;
  }
  return null;
}

export interface ForwardOptions {
  targetUrl: string;
  method: string;
  body?: string;
  contentType?: string;
  requestId: string;
  clientIp: string;
  env: Env;
  config: GateConfig;
  corsHeaders: Record<string, string>;
}

/**
 * Forward requests safely with:
 * - Scheme, credential, SSRF, and allowed_upstreams checks
 * - Manual redirect handling re-validating every hop against SSRF rules
 * - 10-second AbortController timeout
 * - Original upstream Content-Type preserved (+ nosniff header)
 */
export async function forwardToUpstream(opts: ForwardOptions): Promise<Response> {
  const allowedHosts = getAllowedUpstreams(opts.env, opts.config);
  const allowHttp = Boolean(opts.config.allow_http_upstreams);

  let currentUrl = opts.targetUrl;
  let currentMethod = opts.method;
  let currentBody = opts.body;

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const check = validateOutboundUrl(currentUrl, { allowHttp, allowedHosts });
    if (!check.valid || !check.url) {
      return new Response(
        JSON.stringify({
          error: check.status === 400 ? "Bad Request" : "Forbidden",
          message: check.error || "Target URL destination is restricted",
        }),
        {
          status: check.status ?? 403,
          headers: { "Content-Type": "application/json", ...opts.corsHeaders },
        }
      );
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);

    try {
      const upstreamRes = await fetch(check.url.toString(), {
        method: currentMethod,
        headers: {
          ...(opts.contentType && currentBody ? { "Content-Type": opts.contentType } : {}),
          "X-Forwarded-By": "GATE",
          "X-Request-ID": opts.requestId,
          "X-Client-IP": opts.clientIp,
        },
        body: currentMethod === "GET" || currentMethod === "HEAD" ? undefined : currentBody,
        redirect: "manual",
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      // Re-validate redirect targets to prevent 302 -> 169.254.169.254 SSRF bypass
      if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
        const location = upstreamRes.headers.get("Location");
        if (!location) {
          return new Response(
            JSON.stringify({ error: "Bad Gateway", message: "Upstream redirect missing Location" }),
            { status: 502, headers: { "Content-Type": "application/json", ...opts.corsHeaders } }
          );
        }
        if (hop === MAX_REDIRECT_HOPS) {
          return new Response(
            JSON.stringify({ error: "Bad Gateway", message: "Too many upstream redirects" }),
            { status: 502, headers: { "Content-Type": "application/json", ...opts.corsHeaders } }
          );
        }
        currentUrl = new URL(location, check.url).toString();
        if (upstreamRes.status === 303 || ((upstreamRes.status === 301 || upstreamRes.status === 302) && currentMethod === "POST")) {
          currentMethod = "GET";
          currentBody = undefined;
        }
        continue;
      }

      const upstreamContentType = upstreamRes.headers.get("Content-Type") || "application/octet-stream";
      const nullBodyStatus =
        upstreamRes.status === 204 ||
        upstreamRes.status === 205 ||
        upstreamRes.status === 304 ||
        currentMethod === "HEAD";

      if (nullBodyStatus) {
        return new Response(null, {
          status: upstreamRes.status,
          headers: {
            "Content-Type": upstreamContentType,
            ...opts.corsHeaders,
          },
        });
      }

      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        headers: {
          "Content-Type": upstreamContentType,
          ...opts.corsHeaders,
        },
      });
    } catch (err) {
      clearTimeout(timeoutId);
      const isTimeout =
        err instanceof Error &&
        (err.name === "AbortError" || err.message.toLowerCase().includes("abort"));
      if (isTimeout) {
        return new Response(
          JSON.stringify({ error: "Gateway Timeout", message: "Upstream service response timed out" }),
          { status: 504, headers: { "Content-Type": "application/json", ...opts.corsHeaders } }
        );
      }
      return new Response(
        JSON.stringify({ error: "Bad Gateway", message: "Failed to forward request to upstream service" }),
        { status: 502, headers: { "Content-Type": "application/json", ...opts.corsHeaders } }
      );
    }
  }

  return new Response(
    JSON.stringify({ error: "Bad Gateway", message: "Redirect limit exceeded" }),
    { status: 502, headers: { "Content-Type": "application/json", ...opts.corsHeaders } }
  );
}
