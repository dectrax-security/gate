interface Bucket {
  count: number;
  resetTime: number;
}

const DEFAULT_MAX_TRACKED_IPS = 10_000;
const WINDOW_MS = 60_000;
const ipBuckets = new Map<string, Bucket>();

export function resetRateLimitBuckets(): void {
  ipBuckets.clear();
}

export function getRateLimitBucketCount(): number {
  return ipBuckets.size;
}

function pruneExpired(now: number, maxEntries: number): void {
  for (const [ip, bucket] of ipBuckets) {
    if (now > bucket.resetTime) {
      ipBuckets.delete(ip);
    }
  }

  // If still full (active flood from unique IPs), evict oldest entries FIFO
  while (ipBuckets.size >= maxEntries) {
    const oldestKey = ipBuckets.keys().next().value;
    if (oldestKey === undefined) break;
    ipBuckets.delete(oldestKey);
  }
}

/**
 * Bounded per-IP edge rate limiter with automatic expiry pruning
 * to prevent unbounded memory growth under randomized-IP floods.
 */
export function checkRateLimit(
  ip: string,
  maxRequestsPerMin = 100,
  maxTrackedIps = DEFAULT_MAX_TRACKED_IPS
): { allowed: boolean; retryAfterSeconds?: number } {
  const now = Date.now();
  const existing = ipBuckets.get(ip);

  if (existing && now <= existing.resetTime) {
    if (existing.count >= maxRequestsPerMin) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((existing.resetTime - now) / 1000)),
      };
    }
    existing.count += 1;
    return { allowed: true };
  }

  if (ipBuckets.size >= maxTrackedIps) {
    pruneExpired(now, maxTrackedIps);
  }

  ipBuckets.set(ip, { count: 1, resetTime: now + WINDOW_MS });
  return { allowed: true };
}

/**
 * Extract client IP safely. Trusts CF-Connecting-IP strictly by default;
 * X-Forwarded-For is only read when explicitly enabled via config.
 */
export function getClientIp(request: Request, trustForwardedFor = false): string {
  const cfIp = request.headers.get("CF-Connecting-IP")?.trim();
  if (cfIp) return cfIp;

  if (trustForwardedFor) {
    const xff = request.headers.get("X-Forwarded-For");
    const first = xff?.split(",")[0]?.trim();
    if (first) return first;
  }

  return "unknown";
}
