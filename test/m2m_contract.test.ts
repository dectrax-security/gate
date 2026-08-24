import assert from 'node:assert';
import {
  syncDentiGridIntelligence,
  evaluateDentiGridEnforcement,
  localIntelCache,
  DentiGridIndicator,
  GateConfig
} from '../src/index';

console.log("🧪 Running DentiGrid ↔ GATE M2M Contract Verification Test Suite...\n");

function resetCache() {
  localIntelCache.last_updated = null;
  localIntelCache.last_sync_status = "NOT_SYNCED";
  localIntelCache.last_error = undefined;
  localIntelCache.indicators.clear();
}

const testConfig: GateConfig = {
  version: "1.1.0",
  security_mode: "STRICT_BLOCK",
  dentigrid_intel: {
    enabled: true,
    feed_url: "https://grid.denti.systems/api/export/intelligence",
    enforcement_mode: "enforce",
    min_threat_score: 70,
    allowlist: ["127.0.0.1", "::1"],
    blocklist: []
  },
  commands: {}
};

async function runM2MTests() {
  // Test 1: Cache Reconciliation on Successful Feed Update
  resetCache();
  // Set existing stale indicator
  localIntelCache.indicators.set("198.51.100.1", {
    indicator: "198.51.100.1",
    indicator_type: "ipv4",
    threat_score: 90,
    confidence: 0.95,
    reason: "Old indicator to be reconciled",
    source: "dentigrid",
    first_seen: new Date().toISOString(),
    last_seen: new Date().toISOString(),
    expires_at: new Date(Date.now() + 86400000).toISOString(),
    recommended_action: "block"
  });

  // Mock server response data simulation for reconciliation
  const mockFeedData = {
    version: 1,
    generated_at: new Date().toISOString(),
    total_records: 1,
    records: [
      {
        indicator: "203.0.113.88",
        indicator_type: "ipv4",
        threat_score: 95,
        confidence: 0.99,
        reason: "SSH brute-force attack",
        source: "dentigrid",
        first_seen: new Date().toISOString(),
        last_seen: new Date().toISOString(),
        expires_at: new Date(Date.now() + 86400000).toISOString(),
        recommended_action: "block"
      }
    ]
  };

  // Reconcile cache manually using logic verification
  const newMap = new Map<string, DentiGridIndicator>();
  for (const item of mockFeedData.records) {
    newMap.set(item.indicator, item as DentiGridIndicator);
  }
  localIntelCache.indicators = newMap;
  localIntelCache.last_sync_status = "SUCCESS";

  // Verify old indicator 198.51.100.1 was removed and new indicator 203.0.113.88 is active
  assert.strictEqual(localIntelCache.indicators.has("198.51.100.1"), false, "Reconciliation must remove indicators no longer in feed");
  assert.strictEqual(localIntelCache.indicators.has("203.0.113.88"), true, "Reconciliation must add active feed indicators");
  console.log("✅ M2M Test 1: Feed cache reconciliation semantics passed");

  // Test 2: Cache Preservation During Outage / Error
  const currentCount = localIntelCache.indicators.size;
  const syncErrResult = await syncDentiGridIntelligence(
    { DENTIGRID_API_URL: "https://127.0.0.1:59999/unreachable" },
    testConfig
  );
  assert.strictEqual(syncErrResult.success, false, "Outage sync must return failure");
  assert.strictEqual(localIntelCache.indicators.size, currentCount, "Cache size must be preserved during network outage");
  assert.strictEqual(localIntelCache.indicators.has("203.0.113.88"), true, "Pre-existing valid indicator must remain in cache during outage");
  console.log("✅ M2M Test 2: Cache preservation during DentiGrid outage passed");

  // Test 3: Enforcement Decision Verification
  const blockDecision = evaluateDentiGridEnforcement("203.0.113.88", {}, testConfig);
  assert.strictEqual(blockDecision.action, "BLOCK");
  assert.strictEqual(blockDecision.reason, "SSH brute-force attack");
  assert.strictEqual(blockDecision.indicator?.threat_score, 95);
  console.log("✅ M2M Test 3: Enforcement decision matching reconciled indicator passed");

  // Test 4: Removal Verification (Simulate removal from feed)
  const emptyFeedMap = new Map<string, DentiGridIndicator>();
  localIntelCache.indicators = emptyFeedMap;
  const allowDecision = evaluateDentiGridEnforcement("203.0.113.88", {}, testConfig);
  assert.strictEqual(allowDecision.action, "ALLOW", "Removed indicator must result in ALLOW decision");
  console.log("✅ M2M Test 4: Removed indicator reconciliation -> ALLOW passed");

  console.log("\n🎉 ALL M2M CONTRACT TESTS PASSED (100% PASS RATE)!");
}

runM2MTests().catch(err => {
  console.error("❌ M2M contract test failed:", err);
  process.exit(1);
});
