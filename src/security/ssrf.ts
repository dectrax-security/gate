/**
 * Parse standard, shorthand, octal, hex, or integer-dword IPv4 representations.
 */
export function parseIPv4(host: string): [number, number, number, number] | null {
  const str = host.trim();

  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(str)) {
    let num: number;
    if (/^0x/i.test(str)) {
      num = parseInt(str, 16);
    } else if (str.startsWith("0") && str.length > 1 && /^[0-7]+$/.test(str)) {
      num = parseInt(str, 8);
    } else {
      num = parseInt(str, 10);
    }
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) {
      return [(num >>> 24) & 0xff, (num >>> 16) & 0xff, (num >>> 8) & 0xff, num & 0xff];
    }
  }

  const parts = str.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    let val: number;
    if (/^0x/i.test(part)) {
      if (!/^0x[0-9a-f]+$/i.test(part)) return null;
      val = parseInt(part, 16);
    } else if (part.startsWith("0") && part.length > 1) {
      if (!/^0[0-7]+$/.test(part)) return null;
      val = parseInt(part, 8);
    } else {
      if (!/^\d+$/.test(part)) return null;
      val = parseInt(part, 10);
    }
    if (!Number.isInteger(val) || val < 0) return null;
    nums.push(val);
  }

  if (nums.length === 4 && nums.every((n) => n <= 255)) {
    return [nums[0], nums[1], nums[2], nums[3]];
  }
  if (nums.length === 3 && nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) {
    return [nums[0], nums[1], (nums[2] >>> 8) & 0xff, nums[2] & 0xff];
  }
  if (nums.length === 2 && nums[0] <= 255 && nums[1] <= 0xffffff) {
    return [nums[0], (nums[1] >>> 16) & 0xff, (nums[1] >>> 8) & 0xff, nums[1] & 0xff];
  }
  if (nums.length === 1 && nums[0] <= 0xffffffff) {
    return [
      (nums[0] >>> 24) & 0xff,
      (nums[0] >>> 16) & 0xff,
      (nums[0] >>> 8) & 0xff,
      nums[0] & 0xff,
    ];
  }

  return null;
}

export function isPrivateIPv4(a: number, b: number, c: number, _d: number): boolean {
  if (a === 0) return true; // Current network
  if (a === 10) return true; // RFC 1918
  if (a === 127) return true; // Loopback
  if (a === 169 && b === 254) return true; // Link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

export function parseAndCheckIPv6(rawHost: string): boolean | null {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  if (!host.includes(":")) return null;

  // NAT64 well-known prefix (64:ff9b::/96) and local-use (64:ff9b:1::/48)
  if (/^0*64:0*ff9b:(?:0*1:)?/i.test(host)) {
    return true;
  }

  // IPv6-mapped / compatible IPv4 (::ffff:127.0.0.1 or ::ffff:7f00:0001)
  const mappedMatch = host.match(/^(?:::ffff:(?:0{1,4}:)?|0*:0*:0*:0*:0*:(?:ffff|0*):)(.+)$/i);
  if (mappedMatch) {
    const embedded = mappedMatch[1];
    const embeddedIPv4 = parseIPv4(embedded);
    if (embeddedIPv4) return isPrivateIPv4(...embeddedIPv4);

    const hexParts = embedded.split(":");
    if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/i.test(p))) {
      const high = parseInt(hexParts[0], 16);
      const low = parseInt(hexParts[1], 16);
      return isPrivateIPv4((high >> 8) & 0xff, high & 0xff, (low >> 8) & 0xff, low & 0xff);
    }
  }

  if (
    host === "::" ||
    host === "::1" ||
    /^0*(?::0*)*:?0*1$/.test(host) ||
    /^0*(?::0*)+$/.test(host)
  ) {
    return true;
  }

  const firstColon = host.indexOf(":");
  const firstBlockStr = firstColon === 0 ? "" : host.slice(0, firstColon);
  const firstBlock = firstBlockStr ? parseInt(firstBlockStr, 16) : 0;

  if ((firstBlock & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
  if ((firstBlock & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
  if ((firstBlock & 0xffc0) === 0xfec0) return true; // Deprecated site-local
  if ((firstBlock & 0xff00) === 0xff00) return true; // Multicast ff00::/8

  return false;
}

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".lan",
  ".home",
  ".home.arpa",
  ".corp",
  ".test",
  ".invalid",
  ".onion",
  ".i2p",
  ".nip.io",
  ".sslip.io",
  ".localtest.me",
  ".vcap.me",
  ".lvh.me",
];

export function isPrivateOrReservedIP(hostname: string): boolean {
  let cleanHost = hostname.trim().toLowerCase().replace(/\.+$/, "");

  if (cleanHost.startsWith("[")) {
    const endBracket = cleanHost.indexOf("]");
    if (endBracket !== -1) {
      cleanHost = cleanHost.slice(1, endBracket);
    }
  } else {
    const colonIdx = cleanHost.indexOf(":");
    if (
      colonIdx !== -1 &&
      !cleanHost.includes("::") &&
      cleanHost.indexOf(":", colonIdx + 1) === -1
    ) {
      cleanHost = cleanHost.slice(0, colonIdx);
    }
  }

  if (cleanHost === "localhost" || BLOCKED_SUFFIXES.some((s) => cleanHost.endsWith(s))) {
    return true;
  }

  const ipv6Check = parseAndCheckIPv6(cleanHost);
  if (ipv6Check !== null) return ipv6Check;

  const ipv4 = parseIPv4(cleanHost);
  if (ipv4) return isPrivateIPv4(...ipv4);

  return false;
}

export function matchesAllowedHost(hostname: string, allowlist: string[]): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  return allowlist.some((raw) => {
    const entry = raw.trim().toLowerCase().replace(/\.+$/, "");
    if (!entry) return false;
    if (entry.startsWith("*.")) {
      const suffix = entry.slice(1); // ".example.com"
      return host.endsWith(suffix) && host.length > suffix.length;
    }
    return host === entry;
  });
}

export interface OutboundUrlResult {
  valid: boolean;
  url?: URL;
  status?: 400 | 403;
  error?: string;
}

/**
 * Full outbound URL validation:
 * - Parses cleanly
 * - Enforces HTTPS (HTTP allowed only when explicitly opted in)
 * - Rejects embedded credentials (user:pass@host)
 * - Blocks private/loopback/metadata/rebinding targets
 * - Enforces allowed_upstreams allowlist when non-empty
 */
export function validateOutboundUrl(
  rawUrl: string,
  options: { allowHttp?: boolean; allowedHosts?: string[] } = {}
): OutboundUrlResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, status: 400, error: "Invalid target URL format" };
  }

  const allowedProtocols = options.allowHttp ? ["https:", "http:"] : ["https:"];
  if (!allowedProtocols.includes(parsed.protocol)) {
    return {
      valid: false,
      status: 403,
      error: `URL scheme '${parsed.protocol}' is not permitted`,
    };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, status: 403, error: "Embedded URL credentials are not permitted" };
  }

  if (isPrivateOrReservedIP(parsed.hostname)) {
    return { valid: false, status: 403, error: "SSRF Protection: destination is restricted" };
  }

  if (options.allowedHosts && options.allowedHosts.length > 0) {
    if (!matchesAllowedHost(parsed.hostname, options.allowedHosts)) {
      return {
        valid: false,
        status: 403,
        error: `Upstream host '${parsed.hostname}' is not in allowed_upstreams`,
      };
    }
  }

  return { valid: true, url: parsed };
}
