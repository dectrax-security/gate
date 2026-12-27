/**
 * GATE v2.0.0 — Zero-Trust Edge API & AI/MCP Security Gateway
 * Lightweight, MIT open-source Cloudflare Worker with fail-closed auth,
 * SSRF/redirect defense, bounded rate limiting, opt-in DentiGrid intel sync,
 * stealth decoy mode, and HMAC-SHA256 telemetry.
 */

import { loadGateConfig, resetConfigCache } from "./config";
import { generateStealthDecoy } from "./deception/decoy";
import {
  evaluateDentiGridEnforcement,
  hydrateIntelFromKv,
  isIpInCidr,
  localIntelCache,
  resetIntelCache,
  syncDentiGridIntelligence,
} from "./intel/dentigrid";
import { buildCorsHeaders, forwardToUpstream, matchRouteRule, resolveRouteTarget } from "./proxy/upstream";
import { handleHealth, handleStatus } from "./routes/health";
import { sha256Hex, timingSafeEqual, verifyAuthorization } from "./security/auth";
import { checkRateLimit, getClientIp, resetRateLimitBuckets } from "./security/rateLimit";
import {
  isPrivateOrReservedIP,
  matchesAllowedHost,
  parseAndCheckIPv6,
  parseIPv4,
  validateOutboundUrl,
} from "./security/ssrf";
import {
  DEFAULT_MAX_BODY_BYTES,
  detectThreatPatterns,
  parseCommandBody,
  readBodyWithLimit,
  validateAgainstSchema,
  validateMcpPayload,
  validateParameterValue,
} from "./security/validate";
import { computeHmacSha256, dispatchSecurityTelemetry } from "./telemetry/dispatch";
import type { Env } from "./types";

function generateRequestId(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `req_${hex}_${Date.now()}`;
}

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  corsHeaders: Record<string, string>
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...corsHeaders,
    },
  });
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const requestId = generateRequestId();
    const config = await loadGateConfig(env);
    const corsHeaders = buildCorsHeaders(request, requestId, config);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 200, headers: corsHeaders });
    }

    const url = new URL(request.url);

    // 1. Lightweight unauthenticated liveness check
    if (request.method === "GET" && url.pathname === "/health") {
      return handleHealth(config, corsHeaders);
    }

    // 2. Bounded pre-parse rate limiting (runs before auth/KV/body parsing)
    const clientIp = getClientIp(request, Boolean(config.trust_forwarded_for));
    if (config.rate_limit?.enabled) {
      const rl = checkRateLimit(
        clientIp,
        config.rate_limit.requests_per_minute,
        config.rate_limit.max_tracked_ips
      );
      if (!rl.allowed) {
        return jsonResponse(
          { error: "Too Many Requests", message: "Rate limit exceeded" },
          429,
          { ...corsHeaders, "Retry-After": String(rl.retryAfterSeconds ?? 60) }
        );
      }
    }

    // 3. Fail-closed Bearer authorization
    const authCheck = await verifyAuthorization(request.headers.get("Authorization"), env);
    if (!authCheck.valid) {
      return jsonResponse(
        {
          error: authCheck.status === 503 ? "Service Unavailable" : "Unauthorized",
          message: authCheck.error ?? "Unauthorized",
        },
        authCheck.status ?? 401,
        corsHeaders
      );
    }

    // 4. Authenticated operational status endpoint (zero secrets exposed)
    if (request.method === "GET" && url.pathname === "/status") {
      await hydrateIntelFromKv(env);
      return handleStatus(config, corsHeaders);
    }

    // 5. Threat intelligence enforcement (hydrates snapshot from KV if cold)
    await hydrateIntelFromKv(env);
    const intelDecision = evaluateDentiGridEnforcement(clientIp, env, config);
    if (intelDecision.action === "BLOCK" && intelDecision.mode === "enforce") {
      const ind = intelDecision.indicator;
      const confidenceVal = ind?.confidence ?? 0.95;
      const confidencePct = `${Math.round(confidenceVal <= 1 ? confidenceVal * 100 : confidenceVal)}%`;
      await dispatchSecurityTelemetry(
        config,
        {
          request_id: requestId,
          alert_type: "intel_block",
          mode: config.security_mode,
          error: ind?.reason || intelDecision.reason,
          ip: clientIp,
        },
        env,
        ctx
      );
      return jsonResponse(
        {
          error: "Forbidden",
          message: "Access blocked by threat intelligence policy",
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
        },
        403,
        corsHeaders
      );
    }

    const maxBytes = config.max_body_bytes ?? DEFAULT_MAX_BODY_BYTES;
    const mcpPath = config.mcp?.path || "/mcp";

    // 6A. Optional AI/MCP JSON-RPC 2.0 tool-guard mode
    if (config.mcp?.enabled && request.method === "POST" && url.pathname === mcpPath) {
      if (!config.mcp.upstream) {
        return jsonResponse(
          { error: "Service Unavailable", message: "MCP upstream URL is not configured" },
          503,
          corsHeaders
        );
      }
      const bodyRes = await readBodyWithLimit(request, maxBytes);
      if (!bodyRes.ok || bodyRes.text === undefined) {
        return jsonResponse(
          { error: bodyRes.status === 413 ? "Payload Too Large" : "Bad Request", message: bodyRes.error ?? "Invalid body" },
          bodyRes.status ?? 400,
          corsHeaders
        );
      }
      const mcpCheck = validateMcpPayload(bodyRes.text, config);
      if (!mcpCheck.valid) {
        await dispatchSecurityTelemetry(
          config,
          {
            request_id: requestId,
            alert_type: "mcp_violation",
            mode: config.security_mode,
            command: mcpCheck.toolName,
            error: mcpCheck.error,
            ip: clientIp,
          },
          env,
          ctx
        );
        return jsonResponse({ error: "Forbidden", message: mcpCheck.error ?? "Rejected" }, 403, corsHeaders);
      }
      return forwardToUpstream({
        targetUrl: config.mcp.upstream,
        method: "POST",
        body: bodyRes.text,
        contentType: request.headers.get("Content-Type") || "application/json",
        requestId,
        clientIp,
        env,
        config,
        corsHeaders,
      });
    }

    // 6B. Optional REST path-based reverse-proxy mode
    if (config.routes && config.routes.length > 0) {
      const rule = matchRouteRule(url.pathname, request.method, config.routes);
      if (rule) {
        if (url.search) {
          const queryThreat = detectThreatPatterns(url.search);
          if (queryThreat.detected) {
            await dispatchSecurityTelemetry(
              config,
              {
                request_id: requestId,
                alert_type: "threat_detected",
                mode: config.security_mode,
                pattern: queryThreat.pattern,
                ip: clientIp,
              },
              env,
              ctx
            );
            return jsonResponse(
              { error: "Forbidden", message: "Request contains potentially malicious content" },
              403,
              corsHeaders
            );
          }
        }
        let forwardBody: string | undefined;
        if (request.method !== "GET" && request.method !== "HEAD") {
          const bodyRes = await readBodyWithLimit(request, maxBytes);
          if (!bodyRes.ok || bodyRes.text === undefined) {
            return jsonResponse(
              { error: bodyRes.status === 413 ? "Payload Too Large" : "Bad Request", message: bodyRes.error ?? "Invalid body" },
              bodyRes.status ?? 400,
              corsHeaders
            );
          }
          const threat = detectThreatPatterns(bodyRes.text);
          if (threat.detected) {
            await dispatchSecurityTelemetry(
              config,
              {
                request_id: requestId,
                alert_type: "threat_detected",
                mode: config.security_mode,
                pattern: threat.pattern,
                ip: clientIp,
              },
              env,
              ctx
            );
            return jsonResponse(
              { error: "Forbidden", message: "Request contains potentially malicious content" },
              403,
              corsHeaders
            );
          }
          forwardBody = bodyRes.text;
        }
        const target = resolveRouteTarget(url.pathname, url.search, rule);
        if (!target) {
          return jsonResponse(
            { error: "Forbidden", message: "Invalid route path for upstream origin" },
            403,
            corsHeaders
          );
        }
        return forwardToUpstream({
          targetUrl: target,
          method: request.method,
          body: forwardBody,
          contentType: request.headers.get("Content-Type") || undefined,
          requestId,
          clientIp,
          env,
          config,
          corsHeaders,
        });
      }
    }

    // 6C. Default v1.1-compatible POST JSON command-gateway mode
    if (request.method !== "POST") {
      return jsonResponse(
        { error: "Method not allowed", message: "Only POST requests are accepted on this route" },
        405,
        corsHeaders
      );
    }

    const bodyParse = await parseCommandBody(request, maxBytes);
    if (!bodyParse.valid || !bodyParse.data) {
      const errorLabel =
        bodyParse.status === 413
          ? "Payload Too Large"
          : bodyParse.status === 415
          ? "Unsupported Media Type"
          : "Bad Request";
      return jsonResponse(
        { error: errorLabel, message: bodyParse.error ?? "Invalid request" },
        bodyParse.status ?? 400,
        corsHeaders
      );
    }

    const gateRequest = bodyParse.data;
    const schemaCheck = validateAgainstSchema(gateRequest, config);
    if (!schemaCheck.valid) {
      const decoy =
        config.security_mode === "HONEYPOT_DECEIVE"
          ? generateStealthDecoy(gateRequest.command)
          : undefined;
      await dispatchSecurityTelemetry(
        config,
        {
          request_id: requestId,
          alert_type: "schema_violation",
          mode: config.security_mode,
          command: gateRequest.command,
          error: schemaCheck.error,
          correlation_token: decoy?.correlationToken,
          ip: clientIp,
        },
        env,
        ctx
      );
      if (decoy) {
        return jsonResponse(decoy.body, 200, corsHeaders);
      }
      return jsonResponse({ error: "Forbidden", message: schemaCheck.error ?? "Forbidden" }, 403, corsHeaders);
    }

    const threatCheck = detectThreatPatterns(JSON.stringify(gateRequest));
    if (threatCheck.detected) {
      const decoy =
        config.security_mode === "HONEYPOT_DECEIVE"
          ? generateStealthDecoy(gateRequest.command)
          : undefined;
      await dispatchSecurityTelemetry(
        config,
        {
          request_id: requestId,
          alert_type: "threat_detected",
          mode: config.security_mode,
          command: gateRequest.command,
          pattern: threatCheck.pattern,
          correlation_token: decoy?.correlationToken,
          ip: clientIp,
        },
        env,
        ctx
      );
      if (decoy) {
        return jsonResponse(decoy.body, 200, corsHeaders);
      }
      return jsonResponse(
        { error: "Forbidden", message: "Request contains potentially malicious content" },
        403,
        corsHeaders
      );
    }

    return forwardToUpstream({
      targetUrl: gateRequest.target_url,
      method: "POST",
      body: JSON.stringify({ command: gateRequest.command, params: gateRequest.params }),
      contentType: "application/json",
      requestId,
      clientIp,
      env,
      config,
      corsHeaders,
    });
  },

  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    const config = await loadGateConfig(env);
    ctx.waitUntil(syncDentiGridIntelligence(env, config));
  },
};

export {
  computeHmacSha256,
  detectThreatPatterns,
  evaluateDentiGridEnforcement,
  generateStealthDecoy,
  isIpInCidr,
  isPrivateOrReservedIP,
  loadGateConfig,
  localIntelCache,
  matchesAllowedHost,
  parseAndCheckIPv6,
  parseIPv4,
  resetConfigCache,
  resetIntelCache,
  resetRateLimitBuckets,
  resolveRouteTarget,
  sha256Hex,
  syncDentiGridIntelligence,
  timingSafeEqual,
  validateAgainstSchema,
  validateMcpPayload,
  validateOutboundUrl,
  validateParameterValue,
  verifyAuthorization,
};

export type {
  CommandSchema,
  DentiGridIndicator,
  DentiGridIntelConfig,
  EnforcementDecision,
  Env,
  GateCommandRequest,
  GateConfig,
  LocalIntelCache,
  McpConfig,
  ParameterSchema,
  RouteRule,
} from "./types";
