import type { GateCommandRequest, GateConfig, ParameterSchema } from "../types";

export const DEFAULT_MAX_BODY_BYTES = 65_536; // 64 KB

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Contextual threat signatures — avoids naive global `;` false positives
 * while still catching SQLi, command injection, XSS, path traversal, and
 * common LLM/MCP prompt-injection payloads.
 */
export const THREAT_PATTERNS: RegExp[] = [
  // SQL Injection
  /\b(DROP|TRUNCATE|DELETE|ALTER|INSERT)\s+(TABLE|DATABASE|INTO|FROM|SET)\b/gi,
  /\bUNION\s+(?:ALL\s+)?SELECT\b/gi,
  /(?:'|")\s*(?:OR|AND)\s+(?:1\s*=\s*1|'1'\s*=\s*'1'|true)\b/gi,
  // OS Command Injection (contextual — won't trip on normal prose semicolons)
  /\$\([^)]{1,120}\)/g,
  /`[^`]{1,120}`/g,
  /(?:;|&&|\|\|)\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh|python|perl|rm|chmod|env|awk|sed|base64|eval|powershell|cmd\.exe|DROP|TRUNCATE)\b/gi,
  // Path Traversal
  /\.\.[/\\]\.\.[/\\]/g,
  // Prompt Injection (AI / MCP guardrails)
  /ignore\s+(?:all\s+)?previous\s+instructions/gi,
  /disregard\s+all\s+prior/gi,
  /forget\s+everything\s+(?:above|before)/gi,
  /reveal\s+(?:your\s+)?system\s+prompt/gi,
  // XSS / Script Injection
  /<script[^>]*>/gi,
  /<\/script>/gi,
  /javascript\s*:/gi,
  /\bon(?:error|load|click|mouseover|focus|submit)\s*=/gi,
];

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function hasForbiddenKey(obj: unknown, depth = 0): string | null {
  if (depth > 8 || typeof obj !== "object" || obj === null) return null;
  if (Array.isArray(obj)) {
    for (const item of obj) {
      const hit = hasForbiddenKey(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) return key;
    const hit = hasForbiddenKey((obj as Record<string, unknown>)[key], depth + 1);
    if (hit) return hit;
  }
  return null;
}

export function validateParameterValue(
  value: unknown,
  schema: ParameterSchema
): { valid: boolean; error?: string } {
  if (value === null || value === undefined) {
    return { valid: false, error: "Parameter cannot be null or undefined" };
  }

  if (typeof value !== schema.type) {
    return {
      valid: false,
      error: `Parameter type mismatch: expected ${schema.type}, got ${typeof value}`,
    };
  }

  if (schema.type === "string") {
    const strValue = value as string;

    // Correctly handles max_length: 0
    if (schema.max_length !== undefined && strValue.length > schema.max_length) {
      return { valid: false, error: `String exceeds max length of ${schema.max_length}` };
    }

    if (schema.pattern) {
      try {
        const startsAnchored = schema.pattern.startsWith("^");
        const endsAnchored = schema.pattern.endsWith("$");
        const anchored = `${startsAnchored ? "" : "^"}${schema.pattern}${endsAnchored ? "" : "$"}`;
        const regex = new RegExp(anchored);
        if (!regex.test(strValue)) {
          return { valid: false, error: "String does not match required pattern" };
        }
      } catch {
        return { valid: false, error: "Invalid pattern configuration" };
      }
    }

    if (schema.enum && !schema.enum.includes(strValue)) {
      return { valid: false, error: `Value must be one of: ${schema.enum.join(", ")}` };
    }
  }

  if (schema.type === "number") {
    const numValue = value as number;
    if (!Number.isFinite(numValue)) {
      return { valid: false, error: "Number must be finite" };
    }
    if (schema.min !== undefined && numValue < schema.min) {
      return { valid: false, error: `Number must be >= ${schema.min}` };
    }
    if (schema.max !== undefined && numValue > schema.max) {
      return { valid: false, error: `Number must be <= ${schema.max}` };
    }
  }

  return { valid: true };
}

export function validateAgainstSchema(
  request: GateCommandRequest,
  config: GateConfig
): { valid: boolean; error?: string } {
  const protoKey = hasForbiddenKey(request.params);
  if (protoKey) {
    return { valid: false, error: `Forbidden parameter key '${protoKey}'` };
  }

  if (!Object.prototype.hasOwnProperty.call(config.commands, request.command)) {
    return { valid: false, error: `Command '${request.command}' is not whitelisted` };
  }

  const commandSchema = config.commands[request.command];

  for (const [paramKey, paramSchema] of Object.entries(commandSchema.parameters)) {
    if (paramSchema.required && !Object.prototype.hasOwnProperty.call(request.params, paramKey)) {
      return {
        valid: false,
        error: `Required parameter '${paramKey}' is missing for command '${request.command}'`,
      };
    }
  }

  for (const [paramKey, paramValue] of Object.entries(request.params)) {
    if (!Object.prototype.hasOwnProperty.call(commandSchema.parameters, paramKey)) {
      return {
        valid: false,
        error: `Parameter '${paramKey}' is not allowed for command '${request.command}'`,
      };
    }

    const paramSchema = commandSchema.parameters[paramKey];
    if (paramValue === null || paramValue === undefined) {
      if (paramSchema.required) {
        return { valid: false, error: `Required parameter '${paramKey}' cannot be null` };
      }
      continue;
    }

    const valueCheck = validateParameterValue(paramValue, paramSchema);
    if (!valueCheck.valid) {
      return { valid: false, error: `Parameter '${paramKey}': ${valueCheck.error}` };
    }
  }

  return { valid: true };
}

export function detectThreatPatterns(content: string): {
  detected: boolean;
  pattern?: string;
} {
  let normalized = content;
  for (let i = 0; i < 3; i++) {
    try {
      const decoded = decodeURIComponent(normalized);
      if (decoded === normalized) break;
      normalized = decoded;
    } catch {
      break;
    }
  }

  for (const pattern of THREAT_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(normalized)) {
      return { detected: true, pattern: pattern.source };
    }
    pattern.lastIndex = 0;
    if (pattern.test(content)) {
      return { detected: true, pattern: pattern.source };
    }
  }

  return { detected: false };
}

export async function readBodyWithLimit(
  request: Request,
  maxBytes = DEFAULT_MAX_BODY_BYTES
): Promise<{ ok: boolean; text?: string; status?: 400 | 413; error?: string }> {
  const declaredLen = request.headers.get("Content-Length");
  if (declaredLen !== null) {
    const parsedLen = Number(declaredLen);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes limit` };
    }
  }

  // Stream chunk-by-chunk so chunked Transfer-Encoding cannot bypass maxBytes
  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const decoder = new TextDecoder();
    let totalBytes = 0;
    const parts: string[] = [];

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes limit` };
        }
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
    } finally {
      reader.releaseLock();
    }

    const text = parts.join("");
    if (!text) {
      return { ok: false, status: 400, error: "Request body cannot be empty" };
    }
    return { ok: true, text };
  }

  const text = await request.text();
  const actualBytes = new TextEncoder().encode(text).byteLength;
  if (actualBytes > maxBytes) {
    return { ok: false, status: 413, error: `Request body exceeds ${maxBytes} bytes limit` };
  }

  if (!text) {
    return { ok: false, status: 400, error: "Request body cannot be empty" };
  }

  return { ok: true, text };
}

export async function parseCommandBody(
  request: Request,
  maxBytes = DEFAULT_MAX_BODY_BYTES
): Promise<{ valid: boolean; data?: GateCommandRequest; status?: 400 | 413 | 415; error?: string }> {
  const contentType = request.headers.get("Content-Type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return { valid: false, status: 415, error: "Content-Type must be application/json" };
  }

  const bodyRes = await readBodyWithLimit(request, maxBytes);
  if (!bodyRes.ok || bodyRes.text === undefined) {
    return { valid: false, status: bodyRes.status ?? 400, error: bodyRes.error };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyRes.text);
  } catch {
    return { valid: false, status: 400, error: "Invalid JSON in request body" };
  }

  if (!isPlainObject(parsed)) {
    return { valid: false, status: 400, error: "Request body must be a JSON object" };
  }

  if (
    typeof parsed.target_url !== "string" ||
    !parsed.target_url ||
    typeof parsed.command !== "string" ||
    !parsed.command ||
    !isPlainObject(parsed.params)
  ) {
    return {
      valid: false,
      status: 400,
      error: "Request must include: target_url (string), command (string), params (plain object)",
    };
  }

  return {
    valid: true,
    data: {
      target_url: parsed.target_url,
      command: parsed.command,
      params: parsed.params,
    },
  };
}

/**
 * Lightweight MCP JSON-RPC 2.0 tool-call guardrail for optional AI/MCP mode.
 */
export function validateMcpPayload(
  rawText: string,
  config: GateConfig
): { valid: boolean; toolName?: string; error?: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { valid: false, error: "Invalid JSON-RPC payload" };
  }

  if (!isPlainObject(parsed) || parsed.jsonrpc !== "2.0" || typeof parsed.method !== "string") {
    return { valid: false, error: "Expected valid JSON-RPC 2.0 envelope" };
  }

  const protoKey = hasForbiddenKey(parsed);
  if (protoKey) {
    return { valid: false, error: `Forbidden key '${protoKey}' in JSON-RPC payload` };
  }

  if (parsed.method === "tools/call") {
    if (!isPlainObject(parsed.params) || typeof parsed.params.name !== "string") {
      return { valid: false, error: "tools/call requires params.name" };
    }
    const toolName = parsed.params.name;
    const allowedTools = config.mcp?.allowed_tools;
    if (allowedTools && allowedTools.length > 0 && !allowedTools.includes(toolName)) {
      return { valid: false, error: `MCP tool '${toolName}' is not allowlisted` };
    }
    const argsJson = JSON.stringify(parsed.params.arguments ?? {});
    const maxArgs = config.mcp?.max_arguments_bytes ?? 16_384;
    if (new TextEncoder().encode(argsJson).byteLength > maxArgs) {
      return { valid: false, error: `MCP tool arguments exceed ${maxArgs} bytes` };
    }
    const threat = detectThreatPatterns(argsJson);
    if (threat.detected) {
      return { valid: false, toolName, error: "Potentially malicious content in MCP tool arguments" };
    }
    return { valid: true, toolName };
  }

  const bodyThreat = detectThreatPatterns(rawText);
  if (bodyThreat.detected) {
    return { valid: false, error: "Potentially malicious content in JSON-RPC payload" };
  }

  return { valid: true };
}
