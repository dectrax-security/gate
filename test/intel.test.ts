import assert from 'node:assert';
import {
  syncDentiGridIntelligence,
  evaluateDentiGridEnforcement,
  localIntelCache,
  DentiGridIndicator,
  GateConfig
} from '../src/index';

console.log("🧪 Running GATE DentiGrid Threat Intelligence Test Suite...\n");

// Helper to reset local cache before each test
function resetCache() {
  localIntelCache.last_updated = null;
  localIntelCache.last_sync_status = "NOT_SYNCED";
  localIntelCache.last_error = undefined;
  localIntelCache.indicators.clear();
}

const baseConfig: GateConfig = {
  version: "1.1.0",
  security_mode: "STRICT_BLOCK",
  dentigrid_intel: {
    enabled: true,
    feed_url: "https://grid.denti.systems/api/v1/export/json?type=intel",
    enforcement_mode: "enforce",
    min_threat_score: 70,
    allowlist: ["127.0.0.1", "::1", "10.0.0.1"],
    blocklist: ["198.51.100.99"]
  },
  commands: {}
};

async function runTests() {
  // Test 1: Non-matching IP should be allowed
  resetCache();
  const decision1 = evaluateDentiGridEnforcement("198.51.100.1", {}, baseConfig);
  assert.strictEqual(decision1.action, "ALLOW", "Clean IP should be allowed");
  console.log("✅ Test 1: Non-matching clean IP allowed");

  // Test 2: Local Allowlist Overriding Intelligence
  resetCache();
  localIntelCache.indicators.set("10.0.0.1", {
    indicator: "10.0.0.1",
    indicator_type: "ipv4",
    threat_score: 95,
    confidence: 0.99,
    reason: "Known threat",
    source: "dentigrid",
    first_seen: new Date().toISOString(),
    last_seen: new Date().toISOString(),
    expires_at: new Date(Date.now() + 86400000).toISOString(),
    recommended_action: "block"
  });
  const decision2 = evaluateDentiGridEnforcement("10.0.0.1", {}, baseConfig);
  assert.strictEqual(decision2.action, "ALLOW", "Allowlist should override threat match");
  assert.strictEqual(decision2.reason, "Local allowlist override");
  console.log("✅ Test 2: Local allowlist overriding intelligence match passed");

  // Test 3: Local Blocklist Match
  resetCache();
  const decision3 = evaluateDentiGridEnforcement("198.51.100.99", {}, baseConfig);
  assert.strictEqual(decision3.action, "BLOCK", "Local blocklist IP should be blocked");
  assert.strictEqual(decision3.reason, "Matched local blocklist");
  console.log("✅ Test 3: Local blocklist enforcement passed");

  // Test 4: Matching Malicious IP with Explainable Reason
  resetCache();
  const mockMaliciousIP = "203.0.113.42";
  const mockIndicator: DentiGridIndicator = {
    indicator: mockMaliciousIP,
    indicator_type: "ipv4",
    threat_score: 94,
    confidence: 0.98,
    reason: "SSH brute-force activity observed across DentiGrid sensors",
    source: "dentigrid",
    first_seen: "2026-08-20T10:00:00Z",
    last_seen: "2026-08-23T14:30:00Z",
    expires_at: new Date(Date.now() + 86400000).toISOString(),
    recommended_action: "block"
  };
  localIntelCache.indicators.set(mockMaliciousIP, mockIndicator);

  const decision4 = evaluateDentiGridEnforcement(mockMaliciousIP, {}, baseConfig);
  assert.strictEqual(decision4.action, "BLOCK", "Malicious IP should be blocked");
  assert.strictEqual(decision4.indicator?.threat_score, 94);
  assert.strictEqual(decision4.reason, "SSH brute-force activity observed across DentiGrid sensors");
  assert.strictEqual(decision4.indicator?.confidence, 0.98);
  console.log("✅ Test 4: Malicious IP match blocked with explainable reason passed");

  // Test 5: Expired Indicator Should Be Ignored & Purged
  resetCache();
  const expiredIP = "198.51.100.55";
  localIntelCache.indicators.set(expiredIP, {
    indicator: expiredIP,
    indicator_type: "ipv4",
    threat_score: 99,
    confidence: 1.0,
    reason: "Historical attack",
    source: "dentigrid",
    first_seen: "2026-01-01T00:00:00Z",
    last_seen: "2026-01-02T00:00:00Z",
    expires_at: "2026-01-03T00:00:00Z", // Past date
    recommended_action: "block"
  });
  const decision5 = evaluateDentiGridEnforcement(expiredIP, {}, baseConfig);
  assert.strictEqual(decision5.action, "ALLOW", "Expired indicator should be allowed");
  assert.strictEqual(localIntelCache.indicators.has(expiredIP), false, "Expired indicator should be purged from cache");
  console.log("✅ Test 5: Expired indicator handling and auto-purge passed");

  // Test 6: Enforcement Mode: Log-Only
  resetCache();
  localIntelCache.indicators.set(mockMaliciousIP, mockIndicator);
  const logOnlyConfig: GateConfig = {
    ...baseConfig,
    dentigrid_intel: {
      ...baseConfig.dentigrid_intel!,
      enforcement_mode: "log-only"
    }
  };
  const decision6 = evaluateDentiGridEnforcement(mockMaliciousIP, {}, logOnlyConfig);
  assert.strictEqual(decision6.action, "BLOCK", "Evaluates to block intent");
  assert.strictEqual(decision6.mode, "log-only", "Enforcement mode should be log-only");
  console.log("✅ Test 6: Log-only enforcement mode passed");

  // Test 7: Intelligence Disabled
  resetCache();
  localIntelCache.indicators.set(mockMaliciousIP, mockIndicator);
  const disabledConfig: GateConfig = {
    ...baseConfig,
    dentigrid_intel: {
      ...baseConfig.dentigrid_intel!,
      enabled: false
    }
  };
  const decision7 = evaluateDentiGridEnforcement(mockMaliciousIP, {}, disabledConfig);
  assert.strictEqual(decision7.action, "ALLOW", "Disabled intel should allow request");
  console.log("✅ Test 7: Disabled threat intelligence mode passed");

  // Test 8: Fail-Safe Outage Handling (Simulated DentiGrid network error)
  resetCache();
  // Pre-populate with cached entry
  localIntelCache.indicators.set(mockMaliciousIP, mockIndicator);
  // Attempt sync to non-existent endpoint
  const syncRes = await syncDentiGridIntelligence({ DENTIGRID_API_URL: "https://127.0.0.1:59999/invalid" }, baseConfig);
  assert.strictEqual(syncRes.success, false, "Sync should report failure");
  assert.strictEqual(localIntelCache.last_sync_status, "FAILED");
  // Ensure cached intelligence remains active and functional (Fail-safe)
  const decision8 = evaluateDentiGridEnforcement(mockMaliciousIP, {}, baseConfig);
  assert.strictEqual(decision8.action, "BLOCK", "Existing cached blocks must remain active during outage");
  console.log("✅ Test 8: Fail-safe operational behavior during DentiGrid outage passed");

  // Test 9: SSRF Protection on Dynamic Feed URL
  resetCache();
  const ssrfSync = await syncDentiGridIntelligence({ DENTIGRID_API_URL: "http://169.254.169.254/latest/meta-data" }, baseConfig);
  assert.strictEqual(ssrfSync.success, false, "SSRF attempt on feed URL should be blocked");
  assert.ok(ssrfSync.error?.includes("SSRF Protection"));
  console.log("✅ Test 9: SSRF protection on DentiGrid feed URL passed");

  console.log("\n🎉 ALL DENTIGRID INTEL TESTS PASSED (100% PASS RATE)!");
}

runTests().catch(err => {
  console.error("❌ Test suite failed:", err);
  process.exit(1);
});
