import assert from "node:assert";
import gateWorker, {
  computeHmacSha256,
  localIntelCache,
  resetConfigCache,
  resetIntelCache,
  resetRateLimitBuckets,
  syncDentiGridIntelligence,
} from "../src/index";
import type { GateConfig } from "../src/types";

const ctx: ExecutionContext = { waitUntil: () => {}, passThroughOnException: () => {} };

async function runE2E() {
  console.log("Running GATE v2.0.0 End-to-End Security & Pipeline Suite...\n");
  const originalFetch = globalThis.fetch;

  const kvStore = new Map<string, string>();
  const mockKv = {
    get: async (k: string) => kvStore.get(k) ?? null,
    put: async (k: string, v: string) => {
      kvStore.set(k, v);
    },
  };

  let capturedWebhookBody = "";
  let capturedSignature = "";
  let outboundCalls = 0;

  try {
    resetConfigCache();
    resetIntelCache();
    resetRateLimitBuckets();

    // 1. Default config makes ZERO phone-home calls on violation when telemetry unconfigured
    globalThis.fetch = async () => {
      outboundCalls += 1;
      return new Response("unexpected outbound", { status: 500 });
    };

    const blockedNoWebhook = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({
          target_url: "https://api.example.com/records",
          command: "not_allowed",
          params: {},
        }),
      }),
      { GATE_API_KEY: "e2e-key" },
      ctx
    );
    assert.strictEqual(blockedNoWebhook.status, 403);
    assert.strictEqual(outboundCalls, 0, "GATE must NOT phone home unless telemetry is explicitly configured");
    console.log("PASS 1: Zero silent phone-home when telemetry is unconfigured");

    // 2. Opt-in HONEYPOT_DECEIVE serves stealth reply + HMAC-SHA256 signed webhook
    const decoyConfig: GateConfig = {
      version: "2.0.0",
      security_mode: "HONEYPOT_DECEIVE",
      proxy_mode: "command",
      dentigrid_intel: {
        enabled: true,
        feed_url: "https://api.grid.dectrax.com/api/export/intelligence",
        enforcement_mode: "enforce",
        min_threat_score: 70,
        allowlist: ["127.0.0.1", "::1"],
        blocklist: [],
      },
      commands: {
        get_record: {
          parameters: {
            record_id: { type: "string", required: true, pattern: "^[a-zA-Z0-9_-]+$" },
          },
        },
      },
    };
    kvStore.set("gate_config", JSON.stringify(decoyConfig));
    resetConfigCache();

    globalThis.fetch = async (input, init) => {
      const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (urlStr === "https://siem.example.com/ingest") {
        capturedWebhookBody = String(init?.body ?? "");
        const h = new Headers(init?.headers);
        capturedSignature = h.get("X-Dectrax-Signature") ?? "";
        return new Response("ok", { status: 200 });
      }
      if (urlStr === "https://api.example.com/redirect") {
        return new Response(null, { status: 302, headers: { Location: "http://169.254.169.254/latest/meta-data" } });
      }
      if (urlStr === "https://api.grid.dectrax.com/api/export/intelligence") {
        return new Response(
          JSON.stringify({
            version: 1,
            records: [
              {
                indicator: "203.0.113.199",
                threat_score: 95,
                confidence: 0.96,
                reason: "SSH brute-force",
                expires_at: new Date(Date.now() + 86_400_000).toISOString(),
                recommended_action: "block",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (urlStr === "https://api.example.com/html") {
        return new Response("<h1>hello</h1>", { status: 200, headers: { "Content-Type": "text/html" } });
      }
      if (urlStr === "https://api.example.com/empty") {
        return new Response(null, { status: 204 });
      }
      return originalFetch(input, init);
    };

    const env = {
      GATE_API_KEY: "e2e-key",
      GATE_KV: mockKv,
      TELEMETRY_WEBHOOK_URL: "https://siem.example.com/ingest",
      TELEMETRY_SIGNING_SECRET: "hmac-test-secret",
    };

    const decoyRes = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({
          target_url: "https://api.example.com/records",
          command: "get_record",
          params: { record_id: "x", extra: "bad" },
        }),
      }),
      env,
      ctx
    );
    assert.strictEqual(decoyRes.status, 200);
    const decoyText = await decoyRes.text();
    assert.strictEqual(decoyText.toLowerCase().includes("honeypot"), false);
    assert.strictEqual(decoyText.toLowerCase().includes("canary"), false);
    assert.ok(capturedSignature.startsWith("sha256="));
    const expectedSig = `sha256=${await computeHmacSha256("hmac-test-secret", capturedWebhookBody)}`;
    assert.strictEqual(capturedSignature, expectedSig, "Webhook HMAC-SHA256 signature must verify");
    console.log("PASS 2: Stealth decoy + verified HMAC-SHA256 signed telemetry");

    // 3. Upstream 302 redirect to metadata IP is blocked (SSRF bypass closed)
    const redirectRes = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({
          target_url: "https://api.example.com/redirect",
          command: "get_record",
          params: { record_id: "rec_1" },
        }),
      }),
      env,
      ctx
    );
    assert.strictEqual(redirectRes.status, 403, "302 redirect to metadata IP must be blocked");
    console.log("PASS 3: Upstream 302 redirect SSRF bypass blocked");

    // 4. Upstream Content-Type preserved + nosniff header attached
    const htmlRes = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({
          target_url: "https://api.example.com/html",
          command: "get_record",
          params: { record_id: "rec_1" },
        }),
      }),
      env,
      ctx
    );
    assert.strictEqual(htmlRes.status, 200);
    assert.strictEqual(htmlRes.headers.get("Content-Type"), "text/html");
    assert.strictEqual(htmlRes.headers.get("X-Content-Type-Options"), "nosniff");
    console.log("PASS 4: Upstream Content-Type preserved with nosniff");

    // 5. Scheduled sync hydrates cache & blocks malicious IP
    const syncRes = await syncDentiGridIntelligence(env, decoyConfig);
    assert.strictEqual(syncRes.success, true);
    assert.strictEqual(localIntelCache.indicators.has("203.0.113.199"), true);

    const blockedRes = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "203.0.113.199",
        },
        body: JSON.stringify({
          target_url: "https://api.example.com/html",
          command: "get_record",
          params: { record_id: "rec_1" },
        }),
      }),
      env,
      ctx
    );
    assert.strictEqual(blockedRes.status, 403);
    console.log("PASS 5: DentiGrid sync -> edge block enforced end-to-end");

    // 6. Upstream 204 No Content handled without TypeError
    const emptyRes = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({
          target_url: "https://api.example.com/empty",
          command: "get_record",
          params: { record_id: "rec_204" },
        }),
      }),
      env,
      ctx
    );
    assert.strictEqual(emptyRes.status, 204);
    console.log("PASS 6: Upstream 204 No Content handled cleanly");

    // 7. REST route query-string SQLi blocked + chunked stream body cap enforced
    kvStore.set(
      "gate_config",
      JSON.stringify({
        ...decoyConfig,
        max_body_bytes: 64,
        routes: [{ path_prefix: "/v1/", upstream: "https://api.example.com", methods: ["GET", "POST"], strip_prefix: false }],
      })
    );
    resetConfigCache();
    const qsAttack = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/v1/items?q=DROP%20TABLE%20users", {
        method: "GET",
        headers: { Authorization: "Bearer e2e-key", "CF-Connecting-IP": "198.51.100.42" },
      }),
      env,
      ctx
    );
    assert.strictEqual(qsAttack.status, 403);

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"a":"'));
        controller.enqueue(new TextEncoder().encode("x".repeat(128)));
        controller.enqueue(new TextEncoder().encode('"}'));
        controller.close();
      },
    });
    const chunkedRes = await gateWorker.fetch(
      new Request("https://gate.dectrax.com/v1/items", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer e2e-key",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: stream,
        duplex: "half",
      } as RequestInit),
      env,
      ctx
    );
    assert.strictEqual(chunkedRes.status, 413);
    console.log("PASS 7: REST query-string SQLi blocked & chunked stream capped (413)");
  } finally {
    globalThis.fetch = originalFetch;
    resetConfigCache();
  }

  console.log("\nALL GATE v2.0.0 E2E PIPELINE TESTS PASSED (7/7).");
}

runE2E().catch((err) => {
  console.error("E2E test failed:", err);
  process.exit(1);
});
