import { localIntelCache } from "../intel/dentigrid";
import type { GateConfig } from "../types";

export function handleHealth(config: GateConfig, corsHeaders: Record<string, string>): Response {
  return new Response(
    JSON.stringify({
      status: "ok",
      service: "GATE",
      version: config.version,
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        ...corsHeaders,
      },
    }
  );
}

export function handleStatus(config: GateConfig, corsHeaders: Record<string, string>): Response {
  return new Response(
    JSON.stringify({
      status: "ok",
      version: config.version,
      security_mode: config.security_mode,
      proxy_mode: config.proxy_mode ?? "command",
      intel: {
        status: localIntelCache.last_sync_status,
        indicator_count: localIntelCache.indicators.size,
        last_updated: localIntelCache.last_updated,
      },
      commands_count: Object.keys(config.commands).length,
      routes_count: config.routes?.length ?? 0,
      mcp_enabled: Boolean(config.mcp?.enabled),
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        ...corsHeaders,
      },
    }
  );
}
