// Zero-dependency Node 22+ native TypeScript SDK for Portico Portal BFF HMAC-SHA-256 v1
// request authentication, trusted identity header parsing, and HTML escaping.
//
// Intended for polyglot Node/TypeScript vertical slices proxied behind the Portico Axum BFF
// (`/mfe/<slice_id>/*`). Uses only Node built-in modules (`node:crypto`, `node:http`).

import { createHmac, timingSafeEqual } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";

export const DEFAULT_BFF_SIGNING_SECRET = "portico-portal-topology-2-5-hmac-secret-v1";
export const BFF_MAX_SKEW_SECS = 300;

export type HeaderBag = IncomingHttpHeaders | Record<string, string | string[] | undefined>;

export interface PorticoIdentity {
  readonly principal: string;
  readonly displayName: string;
  readonly roleBadge: string;
  readonly rlsVenue: string;
  readonly canWrite: boolean;
  readonly actor: string;
  readonly subject: string;
  readonly delegation: string;
}

export function bffSigningSecret(): string {
  const raw = (process.env.PORTICO_BFF_SIGNING_SECRET || "").trim();
  return raw || DEFAULT_BFF_SIGNING_SECRET;
}

export function bffSignatureRequired(): boolean {
  const raw = (process.env.PORTICO_VERIFY_BFF_SIGNATURE || "1").trim().toLowerCase();
  return !["0", "false", "no", "off"].includes(raw);
}

function rawHeaderOpt(headers: HeaderBag, name: string): string | undefined {
  const lower = name.toLowerCase();
  const direct = (headers as Record<string, string | string[] | undefined>)[lower];
  if (typeof direct === "string") return direct.trim();
  if (Array.isArray(direct)) return (direct[0] ?? "").trim();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      if (typeof v === "string") return v.trim();
      if (Array.isArray(v)) return (v[0] ?? "").trim();
    }
  }
  return undefined;
}

function rawHeader(headers: HeaderBag, name: string): string {
  return rawHeaderOpt(headers, name) ?? "";
}

export function canonicalBffMessage(
  timestampUnix: number,
  method: string,
  path: string,
  headers: HeaderBag,
): string {
  const pathOnly = path.split("?")[0] || "/";
  const canWrite = rawHeader(headers, "x-portico-can-write").toLowerCase() === "true" ? "true" : "false";
  return [
    "v1",
    String(timestampUnix),
    method.trim().toUpperCase(),
    pathOnly,
    rawHeader(headers, "x-portico-principal"),
    rawHeader(headers, "x-portico-display-name"),
    rawHeader(headers, "x-portico-role"),
    rawHeader(headers, "x-portico-rls-venue"),
    canWrite,
    rawHeader(headers, "x-portico-actor"),
    rawHeader(headers, "x-portico-subject"),
    rawHeader(headers, "x-portico-delegation"),
  ].join("\n");
}

export function signBffHeaders(
  method: string,
  path: string,
  headers: Record<string, string>,
  timestampUnix = Math.floor(Date.now() / 1000),
  secret = bffSigningSecret(),
): Record<string, string> {
  const out = { ...headers };
  const msg = canonicalBffMessage(timestampUnix, method, path, out);
  const digest = createHmac("sha256", secret).update(msg, "utf8").digest("hex");
  out["X-Portico-Timestamp"] = String(timestampUnix);
  out["X-Portico-Signature"] = `v1=${digest}`;
  return out;
}

export function verifyBffSignature(
  method: string,
  path: string,
  headers: HeaderBag,
  nowUnix = Math.floor(Date.now() / 1000),
  secret = bffSigningSecret(),
): string | null {
  if (!bffSignatureRequired()) return null;
  const tsRaw = rawHeader(headers, "x-portico-timestamp");
  const sigRaw = rawHeader(headers, "x-portico-signature");
  if (!tsRaw || !sigRaw) {
    return "missing X-Portico-Timestamp or X-Portico-Signature header (direct-to-slice bypass blocked)";
  }
  if (!/^\d+$/.test(tsRaw)) {
    return `invalid X-Portico-Timestamp header '${tsRaw}'`;
  }
  const presented = Number(tsRaw);
  if (Math.abs(nowUnix - presented) > BFF_MAX_SKEW_SECS) {
    return `X-Portico-Timestamp ${presented} outside +/-${BFF_MAX_SKEW_SECS}s window`;
  }
  if (!sigRaw.startsWith("v1=")) {
    return "X-Portico-Signature must use 'v1=' prefix";
  }
  const msg = canonicalBffMessage(presented, method, path, headers);
  const expected = `v1=${createHmac("sha256", secret).update(msg, "utf8").digest("hex")}`;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(sigRaw, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return "X-Portico-Signature HMAC-SHA-256 mismatch (header tampering detected)";
  }
  return null;
}

export function parsePorticoIdentity(headers: HeaderBag): PorticoIdentity {
  const principal = rawHeader(headers, "x-portico-principal") || "anonymous";
  const displayName = rawHeader(headers, "x-portico-display-name") || principal;
  const roleBadge = rawHeader(headers, "x-portico-role") || "Data Owner";
  const rlsVenue = rawHeader(headers, "x-portico-rls-venue");
  const canWriteRaw = rawHeaderOpt(headers, "x-portico-can-write");
  const canWrite = canWriteRaw === undefined ? true : canWriteRaw.toLowerCase() === "true";
  const actor = rawHeader(headers, "x-portico-actor");
  const subject = rawHeader(headers, "x-portico-subject");
  const delegation = rawHeader(headers, "x-portico-delegation");
  return {
    principal,
    displayName,
    roleBadge,
    rlsVenue,
    canWrite,
    actor,
    subject,
    delegation,
  };
}

export function escapeHtml(input: string): string {
  return String(input)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
