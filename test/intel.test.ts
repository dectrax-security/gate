import assert from "node:assert";
import {
  evaluateDentiGridEnforcement,
  hydrateIntelFromKv,
  isIpInCidr,
  localIntelCache,
  resetIntelCache,
  syncDentiGridIntelligence,
} from "../src/intel/dentigrid";
import type { DentiGridIndicator, GateConfig } from "../src/types";

const baseConfig: GateConfig = {
  version: "2.0.0",
  security_mode: "STRICT_BLOCK",
  dentigrid_intel: {
    enabled: true,
    enforcement_mode: "enforce",
    min_threat_score: 70,
    allowlist: ["127.0.0.1", "::1", "10.0.0.1"],
    blocklist: ["198.51.100.99"],
  },
  commands: {},
};

async function runTests() {
  console.log("Running GATE v2.0.0 Threat Intelligence Test Suite...\n");

  // 1. Opt-in skip when no feed_url configured (zero silent phone-home)
  resetIntelCache();
  const skipRes = await syncDentiGridIntelligence({}, baseConfig);
  assert.strictEqual(skipRes.success, true);
  assert.strictEqual(skipRes.skipped, true);
  assert.strictEqual(localIntelCache.last_sync_status, "SKIPPED");
  console.log("PASS 1: Opt-in intel sync skips cleanly when unconfigured");

  // 2. Allowlist overrides matched threat intel
  resetIntelCache();
  localIntelCache.indicators.set("10.0.0.1", {
    indicator: "10.0.0.1",
    indicator_type: "ipv4",
    threat_score: 95,
    confidence: 0.99,
    reason: "Known threat",
    source: "dentigrid",
    first_seen: new Date().toISOString(),
    last_seen: new Date().toISOString(),
    expires_at: new Date(Date.now() + 86_400_000).toISOString(),
    recommended_action: "block",
  });
  const d2 = evaluateDentiGridEnforcement("10.0.0.1", {}, baseConfig);
  assert.strictEqual(d2.action, "ALLOW");
  assert.strictEqual(d2.reason, "Local allowlist override");
  console.log("PASS 2: Local allowlist overrides intelligence match");

  // 3. Local blocklist match
  const d3 = evaluateDentiGridEnforcement("198.51.100.99", {}, baseConfig);
  assert.strictEqual(d3.action, "BLOCK");
  assert.strictEqual(d3.reason, "Matched local blocklist");
  console.log("PASS 3: Local blocklist enforcement");

  // 4. CIDR matching
  assert.strictEqual(isIpInCidr("203.0.113.42", "203.0.113.0/24"), true);
  assert.strictEqual(isIpInCidr("198.51.100.42", "203.0.113.0/24"), false);
  resetIntelCache();
  localIntelCache.indicators.set("203.0.113.0/24", {
    indicator: "203.0.113.0/24",
    indicator_type: "cidr",
    threat_score: 90,
    confidence: 0.95,
    reason: "CIDR EDL match",
    source: "edl-feed",
    first_seen: new Date().toISOString(),
    last_seen: new Date().toISOString(),
    expires_at: new Date(Date.now() + 86_400_000).toISOString(),
    recommended_action: "block",
  });
  assert.strictEqual(evaluateDentiGridEnforcement("203.0.113.17", {}, baseConfig).action, "BLOCK");
  console.log("PASS 4: CIDR range matching enforced");

  // 5. Expired indicator purged automatically
  resetIntelCache();
  const expired: DentiGridIndicator = {
    indicator: "198.51.100.55",
    indicator_type: "ipv4",
    threat_score: 99,
    confidence: 1,
    reason: "Old event",
    source: "dentigrid",
    first_seen: "2026-01-01T00:00:00Z",
    last_seen: "2026-01-02T00:00:00Z",
    expires_at: "2026-01-03T00:00:00Z",
    recommended_action: "block",
  };
  localIntelCache.indicators.set(expired.indicator, expired);
  assert.strictEqual(evaluateDentiGridEnforcement(expired.indicator, {}, baseConfig).action, "ALLOW");
  assert.strictEqual(localIntelCache.indicators.has(expired.indicator), false);
  console.log("PASS 5: Expired indicators auto-purged");

  // 6. Plain-text EDL (.txt) parsing + KV snapshot hydration
  resetIntelCache();
  const originalFetch = globalThis.fetch;
  const kvStore = new Map<string, string>();
  const mockKv = {
    get: async (k: string) => kvStore.get(k) ?? null,
    put: async (k: string, v: string) => {
      kvStore.set(k, v);
    },
  };
  globalThis.fetch = async () =>
    new Response("# DECTRAX community EDL\n198.51.100.10\n203.0.113.0/24 # inline comment\nnot-an-ip\n", {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  try {
    const edlRes = await syncDentiGridIntelligence(
      { DENTIGRID_API_URL: "https://api.grid.dectrax.com/v1/edl/community.txt", GATE_KV: mockKv },
      baseConfig
    );
    assert.strictEqual(edlRes.success, true);
    assert.strictEqual(edlRes.count, 2);
    resetIntelCache();
    await hydrateIntelFromKv({ GATE_KV: mockKv });
    assert.strictEqual(localIntelCache.indicators.has("198.51.100.10"), true);
    assert.strictEqual(localIntelCache.indicators.has("203.0.113.0/24"), true);
    console.log("PASS 6: Plain-text EDL (.txt) sync and KV snapshot hydration");

    // 7. Redirect refusal & SSRF check on feed URL
    globalThis.fetch = async () =>
      new Response(null, { status: 302, headers: { Location: "http://169.254.169.254/latest/meta-data" } });
    const redirRes = await syncDentiGridIntelligence(
      { DENTIGRID_API_URL: "https://api.grid.dectrax.com/v1/edl/community.txt" },
      baseConfig
    );
    assert.strictEqual(redirRes.success, false);
    assert.ok(redirRes.error?.includes("redirect"));
    assert.strictEqual(localIntelCache.indicators.size, 2, "Cache preserved on refused redirect");

    const ssrfRes = await syncDentiGridIntelligence(
      { DENTIGRID_API_URL: "https://169.254.169.254/latest/meta-data" },
      baseConfig
    );
    assert.strictEqual(ssrfRes.success, false);
    assert.ok(ssrfRes.error?.includes("SSRF"));
    console.log("PASS 7: Feed redirect refusal, SSRF protection, and cache preservation");
  } finally {
    globalThis.fetch = originalFetch;
  }

  console.log("\nALL GATE v2.0.0 INTEL TESTS PASSED (7/7).");
}

runTests().catch((err) => {
  console.error("Intel test failed:", err);
  process.exit(1);
});
