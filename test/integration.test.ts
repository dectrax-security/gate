/**
 * GATE v2.0.0 Live Worker Integration Suite
 * Runs against a running `wrangler dev --port 8787` instance.
 */

import assert from "node:assert";

const WORKER_URL = process.env.GATE_TEST_URL || "http://localhost:8787";
const TEST_API_KEY = process.env.GATE_API_KEY || "Bearer test-gate-api-key-12345";

async function req(
  path: string,
  method: string,
  body?: unknown,
  headers: Record<string, string> = {}
) {
  const res = await fetch(`${WORKER_URL}${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text, json: text ? JSON.parse(text) : null };
}

async function run() {
  console.log(`Running GATE v2.0.0 Integration Tests against ${WORKER_URL}...\n`);

  const health = await req("/health", "GET");
  assert.strictEqual(health.status, 200);
  assert.strictEqual(health.json?.status, "ok");
  console.log("PASS 1: GET /health");

  const options = await req("/", "OPTIONS", undefined, { Origin: "https://example.com" });
  assert.strictEqual(options.status, 200);
  console.log("PASS 2: OPTIONS preflight");

  const unauth = await req("/", "POST", { target_url: "https://api.example.com", command: "get_record", params: { record_id: "r1" } });
  assert.strictEqual(unauth.status, 401);
  console.log("PASS 3: Missing auth rejected (401)");

  const statusRes = await req("/status", "GET", undefined, { Authorization: TEST_API_KEY });
  assert.strictEqual(statusRes.status, 200);
  assert.strictEqual(statusRes.json?.version, "2.0.0");
  console.log("PASS 4: Authenticated GET /status");

  const badMethod = await req("/", "DELETE", undefined, { Authorization: TEST_API_KEY });
  assert.strictEqual(badMethod.status, 405);
  console.log("PASS 5: Disallowed method rejected (405)");

  const badSchema = await req(
    "/",
    "POST",
    { target_url: "https://api.example.com", command: "get_record", params: { record_id: "r1", extra: 1 } },
    { Authorization: TEST_API_KEY }
  );
  assert.strictEqual(badSchema.status, 403);
  console.log("PASS 6: Unwhitelisted parameter rejected (403)");

  const badArray = await req(
    "/",
    "POST",
    { target_url: "https://api.example.com", command: "get_record", params: [] },
    { Authorization: TEST_API_KEY }
  );
  assert.strictEqual(badArray.status, 400);
  console.log("PASS 7: Array params rejected (400)");

  const badEnum = await req(
    "/",
    "POST",
    { target_url: "https://api.example.com", command: "create_event", params: { event_type: "invalid", severity: 3 } },
    { Authorization: TEST_API_KEY }
  );
  assert.strictEqual(badEnum.status, 403);
  console.log("PASS 8: Invalid enum rejected (403)");

  const ssrf = await req(
    "/",
    "POST",
    { target_url: "https://169.254.169.254/latest/meta-data", command: "get_record", params: { record_id: "r1" } },
    { Authorization: TEST_API_KEY }
  );
  assert.strictEqual(ssrf.status, 403);
  console.log("PASS 9: SSRF metadata target rejected (403)");

  const sqli = await req(
    "/",
    "POST",
    { target_url: "https://api.example.com", command: "get_record", params: { record_id: "r1 DROP TABLE users" } },
    { Authorization: TEST_API_KEY }
  );
  assert.strictEqual(sqli.status, 403);
  console.log("PASS 10: SQLi payload rejected (403)");

  console.log("\nALL GATE v2.0.0 INTEGRATION TESTS PASSED (10/10).");
}

run().catch((err) => {
  console.error("Integration test failed:", err);
  process.exit(1);
});
