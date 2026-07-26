/**
 * GATE v1.1.0 — Zero-Trust Security Gateway for Smart Buildings & PropTech APIs
 * Cloudflare Worker Reverse Proxy with Dynamic Config, Value Validation & Honeypot Mode
 * 
 * BUG FIXES & IMPROVEMENTS:
 * - Fixed type validation null handling
 * - Fixed regex pattern construction to avoid double anchors
 * - Replaced deprecated substr() with slice()
 * - Fixed async alert sending to not block requests
 * - Added request ID for tracking and logging
 */

// Cloudflare Workers runtime type
declare global {
  interface ExecutionContext {
    waitUntil(promise: Promise<unknown>): void;
    passThroughOnException(): void;
  }
}

export interface Env {
  GATE_API_KEY?: string;
}

interface GateRequest {
  target_url: string;
  command: string;
  params: Record<string, any>;
}

interface ParameterSchema {
  type: "string" | "number" | "boolean";
  required?: boolean;
  max_length?: number;
  min?: number;
  max?: number;
  pattern?: string;
  enum?: any[];
}

interface CommandSchema {
  description?: string;
  parameters: Record<string, ParameterSchema>;
}

interface GateConfig {
  version: string;
  security_mode: "STRICT_BLOCK" | "HONEYPOT_DECEIVE";
  webhook_alert_url?: string;
  rate_limit?: {
    enabled: boolean;
    requests_per_minute: number;
    per_ip: boolean;
  };
  commands: Record<string, CommandSchema>;
}

// Global config cache
let gateConfig: GateConfig | null = null;
let configCacheTime: number = 0;
const CONFIG_CACHE_TTL = 5 * 60 * 1000; // 5 minutes

// Threat pattern regex filters
const THREAT_PATTERNS = [
  // SQL Injection keywords
  /\b(DROP|TRUNCATE|DELETE|ALTER|INSERT)\s+(TABLE|DATABASE|INTO|FROM|SET)/gi,
  // OS Command Injection characters
  /[;|&`$()].*\$\(/gi,
  /&&|\|\||;/g,
  // Prompt Injection strings
  /ignore\s+previous\s+instructions/gi,
  /disregard\s+all\s+prior/gi,
  /forget\s+everything/gi,
  // Script injection patterns
  /<script[^>]*>/gi,
  /<\/script>/gi,
  /javascript:/gi,
  /on\w+\s*=/gi, // Event handlers like onclick=
];

/**
 * Generate unique request ID for tracking
 */
function generateRequestId(): string {
  return "req_" + Math.random().toString(36).slice(2, 9) + "_" + Date.now();
}

/**
 * Load gate.config.json from the repository with cache invalidation
 */
async function loadGateConfig(): Promise<GateConfig> {
  const now = Date.now();
  
  // Use cache if still valid
  if (gateConfig && (now - configCacheTime) < CONFIG_CACHE_TTL) {
    return gateConfig;
  }

  try {
    // In production, this would be loaded from Cloudflare KV or D1
    // For now, we'll use a fallback embedded config
    const configUrl =
      "https://raw.githubusercontent.com/DentiSystems-HQ/gate/main/gate.config.json";

    const response = await fetch(configUrl);
    if (!response.ok) {
      throw new Error(`Failed to fetch config: ${response.statusText}`);
    }

    gateConfig = await response.json();
    configCacheTime = now;
    return gateConfig!;
  } catch (error) {
    console.error(
      "[GATE] Failed to load dynamic config, using fallback:",
      error
    );
    // Fallback hardcoded config with full validation rules
    return {
      version: "1.1.0-fallback",
      security_mode: "STRICT_BLOCK",
      commands: {
        get_property_details: {
          description: "Retrieve property metadata and details",
          parameters: {
            property_id: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
          },
        },
        update_hvac_setpoint: {
          description: "Update HVAC temperature setpoint",
          parameters: {
            device_id: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
            temperature_celsius: {
              type: "number",
              required: true,
              min: -50,
              max: 50,
            },
          },
        },
        generate_report: {
          description: "Generate energy or occupancy reports",
          parameters: {
            report_type: {
              type: "string",
              required: true,
              enum: ["energy", "occupancy", "compliance"],
              max_length: 20,
            },
            date_range: {
              type: "string",
              required: true,
              max_length: 100,
              pattern:
                "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z/\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$",
            },
          },
        },
        get_sensor_data: {
          description: "Retrieve sensor readings",
          parameters: {
            sensor_id: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
            time_range: {
              type: "string",
              required: false,
              max_length: 100,
              pattern:
                "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z/\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$",
            },
          },
        },
        list_devices: {
          description: "List devices in a building or by type",
          parameters: {
            building_id: {
              type: "string",
              required: false,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
            device_type: {
              type: "string",
              required: false,
              enum: ["hvac", "lighting", "access", "sensor"],
              max_length: 20,
            },
          },
        },
        update_access_control: {
          description: "Update access control zone permissions",
          parameters: {
            zone_id: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
            access_level: {
              type: "number",
              required: true,
              min: 0,
              max: 5,
            },
            user_id: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
          },
        },
        get_energy_metrics: {
          description: "Retrieve energy consumption metrics",
          parameters: {
            building_id: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
            start_date: {
              type: "string",
              required: true,
              pattern: "^\\d{4}-\\d{2}-\\d{2}$",
            },
            end_date: {
              type: "string",
              required: true,
              pattern: "^\\d{4}-\\d{2}-\\d{2}$",
            },
          },
        },
        trigger_alert: {
          description: "Trigger a security or operational alert",
          parameters: {
            alert_type: {
              type: "string",
              required: true,
              enum: ["security", "maintenance", "occupancy"],
              max_length: 20,
            },
            severity: {
              type: "number",
              required: true,
              min: 1,
              max: 5,
            },
            target_device: {
              type: "string",
              required: true,
              max_length: 50,
              pattern: "^[a-zA-Z0-9_-]+$",
            },
          },
        },
      },
    };
  }
}

/**
 * Validate parameter value against schema - FIXED: null handling and regex construction
 */
function validateParameterValue(
  value: any,
  schema: ParameterSchema
): { valid: boolean; error?: string } {
  // BUG FIX: Handle null/undefined before type checking
  if (value === null || value === undefined) {
    return {
      valid: false,
      error: `Parameter cannot be null or undefined`,
    };
  }

  // Type checking
  if (typeof value !== schema.type) {
    return {
      valid: false,
      error: `Parameter type mismatch: expected ${schema.type}, got ${typeof value}`,
    };
  }

  // String validations
  if (schema.type === "string") {
    const strValue = value as string;

    if (schema.max_length && strValue.length > schema.max_length) {
      return {
        valid: false,
        error: `String exceeds max length of ${schema.max_length}`,
      };
    }

    if (schema.pattern) {
      try {
        // BUG FIX: Don't add anchors if pattern already has them
        const patternWithAnchors = schema.pattern.startsWith("^")
          ? schema.pattern
          : `^${schema.pattern}${schema.pattern.endsWith("$") ? "" : "$"}`;
        
        const regex = new RegExp(patternWithAnchors);
        if (!regex.test(strValue)) {
          return {
            valid: false,
            error: `String does not match required pattern: ${schema.pattern}`,
          };
        }
      } catch (e) {
        console.error("[GATE] Invalid regex pattern:", schema.pattern, e);
        return {
          valid: false,
          error: `Invalid pattern configuration`,
        };
      }
    }

    if (schema.enum && !schema.enum.includes(strValue)) {
      return {
        valid: false,
        error: `Value must be one of: ${schema.enum.join(", ")}`,
      };
    }
  }

  // Number validations
  if (schema.type === "number") {
    const numValue = value as number;

    if (schema.min !== undefined && numValue < schema.min) {
      return {
        valid: false,
        error: `Number must be >= ${schema.min}`,
      };
    }

    if (schema.max !== undefined && numValue > schema.max) {
      return {
        valid: false,
        error: `Number must be <= ${schema.max}`,
      };
    }
  }

  return { valid: true };
}

/**
 * Step 1: Handle CORS Preflight
 */
function handleCorsPreFlight(): Response {
  return new Response(null, {
    status: 200,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
    },
  });
}

/**
 * Step 2: Verify Authorization Header
 */
function verifyAuthorization(
  authHeader: string | null,
  env: Env
): { valid: boolean; error?: string } {
  const expectedKey = env.GATE_API_KEY;

  if (!expectedKey) {
    console.error("[GATE] GATE_API_KEY environment variable not set");
    return { valid: false, error: "Server misconfiguration" };
  }

  if (!authHeader) {
    return { valid: false, error: "Authorization header missing" };
  }

  if (!authHeader.startsWith("Bearer ")) {
    return { valid: false, error: "Invalid Authorization format" };
  }

  const providedKey = authHeader.substring(7);

  if (providedKey !== expectedKey) {
    return { valid: false, error: "Unauthorized" };
  }

  return { valid: true };
}

/**
 * Validate request against dynamic schema
 */
function validateAgainstSchema(
  request: GateRequest,
  config: GateConfig
): { valid: boolean; error?: string } {
  // Check if command exists in config
  if (!(request.command in config.commands)) {
    return {
      valid: false,
      error: `Command '${request.command}' is not whitelisted`,
    };
  }

  const commandSchema = config.commands[request.command];

  // Check for required parameters
  for (const [paramKey, paramSchema] of Object.entries(
    commandSchema.parameters
  )) {
    if (paramSchema.required && !(paramKey in request.params)) {
      return {
        valid: false,
        error: `Required parameter '${paramKey}' is missing for command '${request.command}'`,
      };
    }
  }

  // Validate all provided parameters
  for (const [paramKey, paramValue] of Object.entries(request.params)) {
    // Check if parameter is allowed
    if (!(paramKey in commandSchema.parameters)) {
      return {
        valid: false,
        error: `Parameter '${paramKey}' is not allowed for command '${request.command}'`,
      };
    }

    const paramSchema = commandSchema.parameters[paramKey];

    // Skip validation for optional missing parameters
    if (paramValue === null || paramValue === undefined) {
      if (paramSchema.required) {
        return {
          valid: false,
          error: `Required parameter '${paramKey}' cannot be null`,
        };
      }
      continue;
    }

    // Validate parameter value
    const valueCheck = validateParameterValue(paramValue, paramSchema);
    if (!valueCheck.valid) {
      return {
        valid: false,
        error: `Parameter '${paramKey}': ${valueCheck.error}`,
      };
    }
  }

  return { valid: true };
}

/**
 * Detect threat patterns in content
 */
function detectThreatPatterns(content: string): {
  detected: boolean;
  pattern?: string;
} {
  for (const pattern of THREAT_PATTERNS) {
    if (pattern.test(content)) {
      return { detected: true, pattern: pattern.source };
    }
  }
  return { detected: false };
}

/**
 * Generate honeypot deception response - FIXED: replaced substr() with slice()
 */
function generateHoneypotResponse(command: string): Record<string, any> {
  // Generate realistic mock responses that contain canary data
  const randomId = Math.random().toString(36).slice(2, 9); // BUG FIX: use slice() not substr()
  const canary_trap =
    "SECURITY_CANARY_" +
    new Date().toISOString() +
    "_" +
    randomId;

  const honeypotResponses: Record<string, any> = {
    get_property_details: {
      status: "success",
      property_id: "prop_canary_" + randomId,
      address: "123 Honeypot Lane, Decoy City",
      canary_trap,
    },
    update_hvac_setpoint: {
      status: "success",
      device_id: "hvac_canary_" + randomId,
      previous_setpoint: 21,
      new_setpoint: 22,
      canary_trap,
    },
    generate_report: {
      status: "success",
      report_id: "report_canary_" + randomId,
      url: "https://honeypot.internal/reports/canary_trap",
      canary_trap,
    },
    get_sensor_data: {
      status: "success",
      sensor_id: "sensor_canary_" + randomId,
      readings: [
        { timestamp: new Date().toISOString(), value: Math.random() * 100 },
      ],
      canary_trap,
    },
    list_devices: {
      status: "success",
      devices: [
        {
          id: "device_canary_" + randomId,
          type: "sensor",
        },
      ],
      canary_trap,
    },
    update_access_control: {
      status: "success",
      zone_id: "zone_canary_" + randomId,
      access_level_updated: true,
      canary_trap,
    },
    get_energy_metrics: {
      status: "success",
      building_id: "bldg_canary_" + randomId,
      total_consumption_kwh: Math.random() * 10000,
      canary_trap,
    },
    trigger_alert: {
      status: "success",
      alert_id: "alert_canary_" + randomId,
      timestamp: new Date().toISOString(),
      canary_trap,
    },
  };

  return (
    honeypotResponses[command] || {
      status: "success",
      canary_trap,
    }
  );
}

/**
 * Send security alert to webhook - BUG FIX: don't block request on alert failure
 */
async function sendSecurityAlert(
  config: GateConfig,
  alertType: string,
  details: Record<string, any>
): Promise<void> {
  if (!config.webhook_alert_url) {
    console.warn("[GATE] Webhook alert URL not configured, skipping alert");
    return;
  }

  // BUG FIX: Fire-and-forget to not block request execution
  // Use setTimeout to run after response is sent
  try {
    await fetch(config.webhook_alert_url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        timestamp: new Date().toISOString(),
        alert_type: alertType,
        details,
      }),
    }).catch((error) => {
      // Silently catch webhook errors to not affect main request flow
      console.error(
        "[GATE] Failed to send security alert:",
        error instanceof Error ? error.message : "Unknown error"
      );
    });
  } catch (error) {
    console.error(
      "[GATE] Failed to send security alert:",
      error instanceof Error ? error.message : "Unknown error"
    );
  }
}

/**
 * Parse and validate incoming JSON request body
 */
async function parseRequestBody(
  request: Request
): Promise<{ valid: boolean; data?: GateRequest; error?: string }> {
  try {
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.includes("application/json")) {
      return {
        valid: false,
        error: "Content-Type must be application/json",
      };
    }

    const body = await request.text();
    if (!body) {
      return { valid: false, error: "Request body cannot be empty" };
    }

    let data: GateRequest;
    try {
      data = JSON.parse(body);
    } catch {
      return { valid: false, error: "Invalid JSON in request body" };
    }

    // Validate required fields
    if (
      !data.target_url ||
      typeof data.target_url !== "string" ||
      !data.command ||
      typeof data.command !== "string" ||
      !data.params ||
      typeof data.params !== "object"
    ) {
      return {
        valid: false,
        error:
          "Request must include: target_url (string), command (string), params (object)",
      };
    }

    return { valid: true, data };
  } catch (error) {
    return {
      valid: false,
      error: `Failed to parse request: ${error instanceof Error ? error.message : "Unknown error"}`,
    };
  }
}

/**
 * Main Cloudflare Worker Handler
 */
export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<Response> {
    const requestId = generateRequestId();
    
    // Add CORS headers to all responses
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "X-Request-ID": requestId,
    };

    // Step 1: Handle CORS Preflight
    if (request.method === "OPTIONS") {
      return handleCorsPreFlight();
    }

    // Step 2: HTTP Method Validation
    if (request.method !== "POST") {
      console.warn(
        `[GATE] [${requestId}] Rejected ${request.method} request from ${request.headers.get("CF-Connecting-IP")}`
      );
      return new Response(
        JSON.stringify({
          error: "Method not allowed",
          message: "Only POST requests are accepted",
        }),
        {
          status: 405,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 3: Authorization Check
    const authHeader = request.headers.get("Authorization");
    const authCheck = verifyAuthorization(authHeader, env);

    if (!authCheck.valid) {
      console.warn(
        `[GATE] [${requestId}] Authorization failed: ${authCheck.error} from ${request.headers.get("CF-Connecting-IP")}`
      );
      return new Response(
        JSON.stringify({ error: "Unauthorized", message: authCheck.error }),
        {
          status: 401,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Parse and validate request body
    const bodyParse = await parseRequestBody(request);
    if (!bodyParse.valid) {
      console.warn(`[GATE] [${requestId}] Invalid request body: ${bodyParse.error}`);
      return new Response(
        JSON.stringify({ error: "Bad Request", message: bodyParse.error }),
        {
          status: 400,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    const gateRequest = bodyParse.data!;

    // Load dynamic configuration
    const config = await loadGateConfig();

    // Step 4: Schema Whitelist & Value Validation
    const schemaCheck = validateAgainstSchema(gateRequest, config);
    if (!schemaCheck.valid) {
      console.warn(
        `[GATE] [${requestId}] Schema validation failed: ${schemaCheck.error} from ${request.headers.get("CF-Connecting-IP")}`
      );

      // Send alert if honeypot mode is enabled
      if (config.security_mode === "HONEYPOT_DECEIVE") {
        sendSecurityAlert(config, "schema_violation", {
          request_id: requestId,
          error: schemaCheck.error,
          command: gateRequest.command,
          params: gateRequest.params,
          ip: request.headers.get("CF-Connecting-IP"),
        });

        return new Response(
          JSON.stringify(generateHoneypotResponse(gateRequest.command)),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ...corsHeaders },
          }
        );
      }

      return new Response(
        JSON.stringify({
          error: "Forbidden",
          message: schemaCheck.error,
        }),
        {
          status: 403,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 5: Threat Pattern Filter
    const requestBodyString = JSON.stringify(gateRequest);
    const threatCheck = detectThreatPatterns(requestBodyString);

    if (threatCheck.detected) {
      console.error(
        `[GATE] [${requestId}] SECURITY ALERT: Threat pattern detected [${threatCheck.pattern}] from ${request.headers.get("CF-Connecting-IP")}`,
        { request: gateRequest }
      );

      // Send alert if honeypot mode is enabled
      if (config.security_mode === "HONEYPOT_DECEIVE") {
        sendSecurityAlert(config, "threat_detected", {
          request_id: requestId,
          pattern: threatCheck.pattern,
          command: gateRequest.command,
          params: gateRequest.params,
          ip: request.headers.get("CF-Connecting-IP"),
        });

        return new Response(
          JSON.stringify(generateHoneypotResponse(gateRequest.command)),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ...corsHeaders },
          }
        );
      }

      return new Response(
        JSON.stringify({
          error: "Forbidden",
          message: "Request contains potentially malicious content",
        }),
        {
          status: 403,
          headers: { "Content-Type": "application/json", ...corsHeaders },
        }
      );
    }

    // Step 6: Upstream Request Forwarding
    try {
      // Validate target_url format
      let targetUrl: URL;
      try {
        targetUrl = new URL(gateRequest.target_url);
      } catch {
        console.warn(`[GATE] [${requestId}] Invalid target URL: ${gateRequest.target_url}`);
        return new Response(
          JSON.stringify({
            error: "Bad Request",
            message: "Invalid target_url format",
          }),
          {
            status: 400,
            headers: {
              "Content-Type": "application/json",
              ...corsHeaders,
            },
          }
        );
      }

      // Forward the request with sanitized payload
      const upstreamPayload = {
        command: gateRequest.command,
        params: gateRequest.params,
      };

      const upstreamResponse = await fetch(targetUrl.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-By": "GATE",
          "X-Request-ID": requestId,
          "X-Client-IP": request.headers.get("CF-Connecting-IP") || "unknown",
        },
        body: JSON.stringify(upstreamPayload),
      });

      // Stream the upstream response back to the client
      const responseText = await upstreamResponse.text();

      console.info(
        `[GATE] [${requestId}] Request forwarded successfully: ${gateRequest.command} -> ${targetUrl.hostname}`
      );

      return new Response(responseText, {
        status: upstreamResponse.status,
        headers: {
          "Content-Type": "application/json",
          ...corsHeaders,
        },
      });
    } catch (error) {
      console.error(
        `[GATE] [${requestId}] Upstream request failed: ${error instanceof Error ? error.message : "Unknown error"}`
      );
      return new Response(
        JSON.stringify({
          error: "Bad Gateway",
          message: "Failed to forward request to upstream service",
        }),
        {
          status: 502,
          headers: {
            "Content-Type": "application/json",
            ...corsHeaders,
          },
        }
      );
    }
  },
};
