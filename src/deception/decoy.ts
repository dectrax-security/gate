/**
 * Stealth deception generator.
 * Returns plausible, low-noise API responses with opaque correlation IDs
 * instead of obvious giveaway strings ("SECURITY_CANARY", "honeypot.internal").
 */

function randomHex(byteCount = 6): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface DecoyResult {
  body: Record<string, unknown>;
  correlationToken: string;
}

export function generateStealthDecoy(command: string): DecoyResult {
  const ref = randomHex(6);
  const correlationToken = `ref_${ref}`;
  const isoNow = new Date().toISOString();

  const profiles: Record<string, Record<string, unknown>> = {
    get_record: {
      ok: true,
      request_ref: correlationToken,
      data: { id: `rec_${ref.slice(0, 8)}`, status: "archived", updated_at: isoNow },
    },
    get_property_details: {
      status: "ok",
      request_ref: correlationToken,
      property: {
        id: `prop_${ref.slice(0, 8)}`,
        region: "us-east",
        tier: "standard",
        updated_at: isoNow,
      },
    },
    update_hvac_setpoint: {
      status: "queued",
      request_ref: correlationToken,
      device_id: `unit_${ref.slice(0, 8)}`,
      scheduled_at: isoNow,
    },
    generate_report: {
      status: "processing",
      request_ref: correlationToken,
      job_id: `job_${ref}`,
      estimated_seconds: 45,
    },
    get_sensor_data: {
      status: "ok",
      request_ref: correlationToken,
      readings: [{ ts: isoNow, value: 21.4, unit: "C" }],
    },
    list_devices: {
      status: "ok",
      request_ref: correlationToken,
      items: [{ id: `dev_${ref.slice(0, 8)}`, state: "idle" }],
      next_cursor: null,
    },
    update_access_control: {
      status: "accepted",
      request_ref: correlationToken,
      change_id: `chg_${ref.slice(0, 8)}`,
    },
    get_energy_metrics: {
      status: "ok",
      request_ref: correlationToken,
      total_kwh: 0,
      interval: "daily",
    },
    trigger_alert: {
      status: "accepted",
      request_ref: correlationToken,
      ticket_id: `evt_${ref.slice(0, 8)}`,
      created_at: isoNow,
    },
  };

  return {
    correlationToken,
    body: profiles[command] ?? {
      status: "accepted",
      request_ref: correlationToken,
      received_at: isoNow,
    },
  };
}
