import assert from "node:assert";
import {
  evaluateDentiGridEnforcement,
  localIntelCache,
  resetIntelCache,
  syncDentiGridIntelligence,
} from "../src/intel/dentigrid";
import type { GateConfig } from "../src/types";

const testConfig: GateConfig = {
  version: "2.0.0",
  security_mode: "STRICT_BLOCK",
  dentigrid_intel: {
    enabled: true,
    feed_url: "https://api.grid.dectrax.com/api/export/intelligence",
    enforcement_mode: "enforce",
    min_threat_score: 70,
    allowlist: ["127.0.0.1", "::1"],
    blocklist: [],
  },
  commands: {},
};

async function runM2MTests() {
  console.log("Running DentiGrid <-> GATE v2.0.0 M2M Contract Suite...\n");
  const originalFetch = globalThis.fetch;

  try {
    // 1. Seed stale record, then sync new record through real syncDentiGridIntelligence()
    resetIntelCache();
    localIntelCache.indicators.set("198.51.100.1", {
      indicator: "198.51.100.1",
      indicator_type: "ipv4",
      threat_score: 90,
      confidence: 0.95,
      reason: "Stale indicator",
      source: "dentigrid",
      first_seen: new Date().toISOString(),
      last_seen: new Date().toISOString(),
      expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      recommended_action: "block",
    });

    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          version: 1,
          records: [
            {
              indicator: "203.0.113.88",
              indicator_type: "ipv4",
              threat_score: 95,
              confidence: 0.99,
              reason: "SSH credential probe",
              source: "dentigrid",
              expires_at: new Date(Date.now() + 86_400_000).toISOString(),
              recommended_action: "block",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );

    const res1 = await syncDentiGridIntelligence({}, testConfig);
    assert.strictEqual(res1.success, true);
    assert.strictEqual(localIntelCache.indicators.has("198.51.100.1"), false, "Stale indicator removed");
    assert.strictEqual(localIntelCache.indicators.has("203.0.113.88"), true, "New indicator ingested");
    console.log("PASS 1: Real sync replaces stale indicators cleanly");

    // 2. Outage preserves existing cache
    globalThis.fetch = async () => new Response("Unavailable", { status: 503 });
    const res2 = await syncDentiGridIntelligence({}, testConfig);
    assert.strictEqual(res2.success, false);
    assert.strictEqual(localIntelCache.indicators.has("203.0.113.88"), true);
    assert.strictEqual(evaluateDentiGridEnforcement("203.0.113.88", {}, testConfig).action, "BLOCK");
    console.log("PASS 2: Outage preserves active indicator cache");

    // 3. Empty valid feed clears removed indicators -> ALLOW
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ version: 1, records: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    const res3 = await syncDentiGridIntelligence({}, testConfig);
    assert.strictEqual(res3.success, true);
    assert.strictEqual(evaluateDentiGridEnforcement("203.0.113.88", {}, testConfig).action, "ALLOW");
    console.log("PASS 3: Removal reconciled -> ALLOW");
  } finally {
    globalThis.fetch = originalFetch;
  }

  console.log("\nALL M2M CONTRACT TESTS PASSED (3/3).");
}

runM2MTests().catch((err) => {
  console.error("M2M contract test failed:", err);
  process.exit(1);
});
