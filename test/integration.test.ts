/**
 * GATE v1.1.0 Integration Test Suite
 * Tests for dynamic config loading, parameter validation, honeypot mode, and security features
 */

const WORKER_URL = "http://localhost:8787";
const TEST_API_KEY = "Bearer test-gate-api-key-12345";

interface TestResult {
  name: string;
  passed: boolean;
  message: string;
  duration: number;
}

const results: TestResult[] = [];

/**
 * Helper: Make HTTP request to GATE worker
 */
async function makeRequest(
  method: string,
  body?: Record<string, any>,
  headers?: Record<string, string>
): Promise<{ status: number; data: any; headers: Record<string, string> }> {
  const requestHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    ...headers,
  };

  const response = await fetch(WORKER_URL, {
    method,
    headers: requestHeaders,
    body: body ? JSON.stringify(body) : undefined,
  });

  const data = await response.text();
  const responseHeaders: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    responseHeaders[key] = value;
  });

  return {
    status: response.status,
    data: data ? JSON.parse(data) : null,
    headers: responseHeaders,
  };
}

/**
 * Test 1: CORS Preflight
 */
async function testCorsPreFlight(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 1: CORS Preflight";

  try {
    const response = await fetch(WORKER_URL, {
      method: "OPTIONS",
      headers: {
        "Access-Control-Request-Method": "POST",
        Origin: "http://example.com",
      },
    });

    const corsOrigin = response.headers.get("Access-Control-Allow-Origin");
    const corsMethods = response.headers.get("Access-Control-Allow-Methods");
    const corsHeaders = response.headers.get("Access-Control-Allow-Headers");

    const passed =
      response.status === 200 &&
      corsOrigin === "*" &&
      corsMethods?.includes("POST") &&
      corsHeaders?.includes("Authorization");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ OPTIONS preflight successful (Status: ${response.status}, CORS headers present)`
        : `❌ CORS preflight failed (Status: ${response.status}, Missing CORS headers)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 2: Unauthorized Access (Missing Bearer Token)
 */
async function testUnauthorizedAccess(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 2: Unauthorized Access (Missing Bearer Token)";

  try {
    const response = await makeRequest("POST", {
      target_url: "https://api.example.com/property",
      command: "get_property_details",
      params: { property_id: "prop_123" },
    });

    const passed =
      response.status === 401 &&
      response.data?.error === "Unauthorized" &&
      response.data?.message?.includes("missing");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Correctly rejected unauthorized request (Status: 401)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 401)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 3: Valid Command Execution (Whitelisted)
 */
async function testValidCommandExecution(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 3: Valid Command Execution (Whitelisted)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/property",
        command: "get_property_details",
        params: { property_id: "prop_123" },
      },
      { Authorization: TEST_API_KEY }
    );

    // Status 200 = successful upstream response
    // Status 502 = upstream unavailable (expected in test environment)
    const passed =
      (response.status === 200 || response.status === 502) &&
      response.headers["content-type"]?.includes("application/json");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Valid command accepted (Status: ${response.status}, forwarded to upstream)`
        : `❌ Unexpected response (Status: ${response.status})`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 4: Schema Violation (Unwhitelisted Parameter)
 */
async function testSchemaViolation(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 4: Schema Violation (Unwhitelisted Parameter)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/property",
        command: "get_property_details",
        params: {
          property_id: "prop_123",
          drop_table: "true", // ❌ Not whitelisted
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      response.data?.message?.includes("drop_table");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Schema violation detected and blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 5: Threat Pattern Detection (SQL Injection)
 */
async function testThreatDetection(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 5: Threat Pattern Detection (SQL Injection)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/property",
        command: "get_property_details",
        params: {
          property_id: "prop_123 DROP TABLE properties", // ❌ SQL injection
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      (response.data?.message?.includes("malicious") ||
        response.data?.message?.includes("pattern"));

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Threat pattern detected and blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 6: Parameter Type Validation (Number Out of Range)
 */
async function testParameterTypeValidation(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 6: Parameter Type Validation (Number Out of Range)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/hvac",
        command: "update_hvac_setpoint",
        params: {
          device_id: "hvac_001",
          temperature_celsius: 99999, // ❌ Exceeds max of 50
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      (response.data?.message?.includes("temperature_celsius") ||
        response.data?.message?.includes("max"));

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Out-of-range parameter blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 7: String Length Validation
 */
async function testStringLengthValidation(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 7: String Length Validation (Exceeds max_length)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/property",
        command: "get_property_details",
        params: {
          property_id: "a".repeat(100), // ❌ Exceeds max_length of 50
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      (response.data?.message?.includes("max_length") ||
        response.data?.message?.includes("max length"));

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ String length violation blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 8: Enum Validation (Invalid Enum Value)
 */
async function testEnumValidation(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 8: Enum Validation (Invalid Enum Value)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/report",
        command: "generate_report",
        params: {
          report_type: "invalid_type", // ❌ Not in enum: ["energy", "occupancy", "compliance"]
          date_range: "2026-01-01T00:00:00Z/2026-12-31T23:59:59Z",
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      (response.data?.message?.includes("enum") ||
        response.data?.message?.includes("one of"));

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Invalid enum value blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 9: Pattern Validation (Invalid Format)
 */
async function testPatternValidation(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 9: Pattern Validation (Invalid Format)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/energy",
        command: "get_energy_metrics",
        params: {
          building_id: "bldg@#$%", // ❌ Does not match pattern: ^[a-zA-Z0-9_-]+$
          start_date: "2026-01-01",
          end_date: "2026-12-31",
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      (response.data?.message?.includes("pattern") ||
        response.data?.message?.includes("format"));

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Invalid pattern format blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 10: Required Parameter Missing
 */
async function testRequiredParameterMissing(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 10: Required Parameter Missing";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/hvac",
        command: "update_hvac_setpoint",
        params: {
          device_id: "hvac_001",
          // ❌ Missing required parameter: temperature_celsius
        },
      },
      { Authorization: TEST_API_KEY }
    );

    const passed =
      response.status === 403 &&
      response.data?.error === "Forbidden" &&
      response.data?.message?.includes("temperature_celsius");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Missing required parameter blocked (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status}, Expected: 403)`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 11: Valid Parameter Within Boundaries
 */
async function testValidParameterWithinBoundaries(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 11: Valid Parameter Within Boundaries";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/hvac",
        command: "update_hvac_setpoint",
        params: {
          device_id: "hvac_001",
          temperature_celsius: 22, // ✅ Within range [-50, 50]
        },
      },
      { Authorization: TEST_API_KEY }
    );

    // Status 200 or 502 is acceptable (depends on upstream)
    const passed =
      (response.status === 200 || response.status === 502) &&
      response.headers["content-type"]?.includes("application/json");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Valid parameter accepted (Status: ${response.status}, forwarded)`
        : `❌ Unexpected response (Status: ${response.status})`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 12: Honeypot Mode - Deception Response on Schema Violation
 * Note: This test assumes honeypot mode is enabled in gate.config.json (security_mode: "HONEYPOT_DECEIVE")
 */
async function testHoneypotDeceptionResponse(): Promise<void> {
  const startTime = Date.now();
  const testName =
    "Test 12: Honeypot Mode - Deception Response on Schema Violation";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/property",
        command: "get_property_details",
        params: {
          property_id: "prop_123",
          malicious_param: "DROP TABLE", // ❌ Not whitelisted
        },
      },
      { Authorization: TEST_API_KEY }
    );

    // In honeypot mode, should return 200 with canary data instead of 403
    // Check if response contains canary trap marker
    const hasCanaryTrap =
      response.data?.canary_trap &&
      response.data.canary_trap.includes("SECURITY_CANARY_");

    const isStrictBlocked = response.status === 403;
    const isHoneypotDeceived =
      response.status === 200 &&
      response.headers["content-type"]?.includes("application/json") &&
      hasCanaryTrap;

    const passed = isStrictBlocked || isHoneypotDeceived;

    results.push({
      name: testName,
      passed,
      message: passed
        ? isHoneypotDeceived
          ? `✅ Honeypot deception response sent (Status: 200, canary trap included)`
          : `✅ Strict mode blocked violation as expected (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status})`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 13: Honeypot Mode - Deception Response on Threat Detection
 */
async function testHoneypotThreatDeception(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 13: Honeypot Mode - Deception Response on Threat";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/property",
        command: "get_property_details",
        params: {
          property_id: "prop_123; DROP TABLE users;", // ❌ SQL injection threat
        },
      },
      { Authorization: TEST_API_KEY }
    );

    // In honeypot mode, should return 200 with canary data instead of 403
    const hasCanaryTrap =
      response.data?.canary_trap &&
      response.data.canary_trap.includes("SECURITY_CANARY_");

    const isStrictBlocked = response.status === 403;
    const isHoneypotDeceived =
      response.status === 200 &&
      response.headers["content-type"]?.includes("application/json") &&
      hasCanaryTrap;

    const passed = isStrictBlocked || isHoneypotDeceived;

    results.push({
      name: testName,
      passed,
      message: passed
        ? isHoneypotDeceived
          ? `✅ Honeypot threat response sent (Status: 200, canary trap included)`
          : `✅ Strict mode blocked threat as expected (Status: 403)`
        : `❌ Unexpected response (Status: ${response.status})`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Test 14: Optional Parameter Missing (Should Pass)
 */
async function testOptionalParameterMissing(): Promise<void> {
  const startTime = Date.now();
  const testName = "Test 14: Optional Parameter Missing (Should Pass)";

  try {
    const response = await makeRequest(
      "POST",
      {
        target_url: "https://api.example.com/sensor",
        command: "get_sensor_data",
        params: {
          sensor_id: "sensor_001",
          // time_range is optional, so this should pass
        },
      },
      { Authorization: TEST_API_KEY }
    );

    // Status 200 or 502 is acceptable (depends on upstream)
    const passed =
      (response.status === 200 || response.status === 502) &&
      response.headers["content-type"]?.includes("application/json");

    results.push({
      name: testName,
      passed,
      message: passed
        ? `✅ Optional parameter handled correctly (Status: ${response.status})`
        : `❌ Unexpected response (Status: ${response.status})`,
      duration: Date.now() - startTime,
    });
  } catch (error) {
    results.push({
      name: testName,
      passed: false,
      message: `❌ Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
      duration: Date.now() - startTime,
    });
  }
}

/**
 * Main Test Runner
 */
async function runAllTests(): Promise<void> {
  console.log("\n" + "=".repeat(80));
  console.log("🧪 GATE v1.1.0 Integration Test Suite");
  console.log("=".repeat(80));
  console.log(`📍 Worker URL: ${WORKER_URL}`);
  console.log(`🔑 Using Bearer Token: ${TEST_API_KEY.substring(0, 20)}...\n`);

  // Run all tests sequentially
  await testCorsPreFlight();
  await testUnauthorizedAccess();
  await testValidCommandExecution();
  await testSchemaViolation();
  await testThreatDetection();
  await testParameterTypeValidation();
  await testStringLengthValidation();
  await testEnumValidation();
  await testPatternValidation();
  await testRequiredParameterMissing();
  await testValidParameterWithinBoundaries();
  await testHoneypotDeceptionResponse();
  await testHoneypotThreatDeception();
  await testOptionalParameterMissing();

  // Print results
  console.log("\n" + "-".repeat(80));
  console.log("📊 Test Results\n");

  for (const result of results) {
    console.log(`${result.passed ? "✅" : "❌"} ${result.name}`);
    console.log(`   ${result.message}`);
    console.log(`   ⏱️  ${result.duration}ms\n`);
  }

  // Summary
  const passed = results.filter((r) => r.passed).length;
  const total = results.length;
  const passRate = ((passed / total) * 100).toFixed(1);

  console.log("-".repeat(80));
  console.log(`\n📈 Summary: ${passed}/${total} tests passed (${passRate}%)\n`);

  if (passed === total) {
    console.log("🎉 All tests passed! GATE v1.1.0 is working correctly.\n");
    process.exit(0);
  } else {
    console.log(
      `⚠️  ${total - passed} test(s) failed or require honeypot mode. Please check the output above.\n`
    );
    process.exit(1);
  }
}

// Run tests
runAllTests().catch((error) => {
  console.error("\n❌ Test runner error:", error);
  process.exit(1);
});
