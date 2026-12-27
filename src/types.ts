declare global {
  interface ExecutionContext {
    waitUntil(promise: Promise<unknown>): void;
    passThroughOnException(): void;
  }

  interface ScheduledEvent {
    cron: string;
    scheduledTime: number;
  }
}

export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface Env {
  GATE_API_KEY?: string;
  GATE_KV?: KVLike;
  ALLOWED_UPSTREAMS?: string;
  DENTIGRID_API_URL?: string;
  DENTIGRID_FEED_TOKEN?: string;
  DENTIGRID_ENFORCEMENT_MODE?: "enforce" | "log-only";
  DENTIGRID_INGEST_URL?: string;
  DENTIGRID_API_KEY?: string;
  TELEMETRY_WEBHOOK_URL?: string;
  TELEMETRY_SIGNING_SECRET?: string;
  TELEMETRY_ORG_ID?: string;
  GATE_NODE_ID?: string;
  LOG_LEVEL?: "debug" | "info" | "warn" | "error";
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
  refresh_interval_seconds?: number;
  enforcement_mode: "enforce" | "log-only";
  min_threat_score?: number;
  allowlist?: string[];
  blocklist?: string[];
}

export interface ParameterSchema {
  type: "string" | "number" | "boolean";
  required?: boolean;
  max_length?: number;
  min?: number;
  max?: number;
  pattern?: string;
  enum?: Array<string | number | boolean>;
}

export interface CommandSchema {
  description?: string;
  parameters: Record<string, ParameterSchema>;
}

export interface RouteRule {
  path_prefix: string;
  upstream: string;
  methods?: string[];
  strip_prefix?: boolean;
}

export interface McpConfig {
  enabled: boolean;
  path?: string;
  upstream?: string;
  allowed_tools?: string[];
  max_arguments_bytes?: number;
}

export interface RateLimitConfig {
  enabled: boolean;
  requests_per_minute: number;
  per_ip: boolean;
  max_tracked_ips?: number;
}

export interface GateConfig {
  version: string;
  security_mode: "STRICT_BLOCK" | "HONEYPOT_DECEIVE";
  proxy_mode?: "command" | "rest" | "mcp" | "hybrid";
  max_body_bytes?: number;
  allow_http_upstreams?: boolean;
  trust_forwarded_for?: boolean;
  allowed_upstreams?: string[];
  cors_origins?: string[];
  webhook_alert_url?: string;
  rate_limit?: RateLimitConfig;
  dentigrid_intel?: DentiGridIntelConfig;
  mcp?: McpConfig;
  routes?: RouteRule[];
  commands: Record<string, CommandSchema>;
}

export interface GateCommandRequest {
  target_url: string;
  command: string;
  params: Record<string, unknown>;
}

export interface LocalIntelCache {
  last_updated: string | null;
  last_sync_status: "SUCCESS" | "FAILED" | "NOT_SYNCED" | "SKIPPED";
  last_error?: string;
  indicators: Map<string, DentiGridIndicator>;
}

export interface EnforcementDecision {
  action: "ALLOW" | "BLOCK";
  mode: "enforce" | "log-only";
  reason: string;
  source_ip: string;
  indicator?: DentiGridIndicator;
}

export type StructuredEventName =
  | "INTELLIGENCE_UPDATE"
  | "INTELLIGENCE_UPDATE_FAILED"
  | "INDICATOR_MATCH"
  | "REQUEST_BLOCKED"
  | "REQUEST_ALLOWED"
  | "INDICATOR_EXPIRED"
  | "DECOY_SERVED"
  | "TELEMETRY_DISPATCH_FAILED"
  | "CONFIG_ERROR";

export function logStructuredEvent(
  event: StructuredEventName,
  details: Record<string, unknown>
): void {
  console.log(
    JSON.stringify({
      event,
      timestamp: new Date().toISOString(),
      ...details,
    })
  );
}
