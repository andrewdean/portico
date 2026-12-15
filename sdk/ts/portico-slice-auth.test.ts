import test from "node:test";
import assert from "node:assert/strict";

import {
  BFF_MAX_SKEW_SECS,
  DEFAULT_BFF_SIGNING_SECRET,
  bffSignatureRequired,
  bffSigningSecret,
  canonicalBffMessage,
  escapeHtml,
  parsePorticoIdentity,
  signBffHeaders,
  verifyBffSignature,
} from "./portico-slice-auth.ts";

test("signBffHeaders and verifyBffSignature complete valid HMAC-SHA-256 v1 roundtrip", () => {
  const now = 1_700_000_000;
  const baseHeaders: Record<string, string> = {
    "X-Portico-Principal": "alice",
    "X-Portico-Display-Name": "Alice Chen",
    "X-Portico-Role": "Data Owner",
    "X-Portico-Rls-Venue": "",
    "X-Portico-Can-Write": "true",
    "X-Portico-Actor": "agent:copilot",
    "X-Portico-Subject": "user:alice",
    "X-Portico-Delegation": "dlg-42",
  };
  const signed = signBffHeaders("POST", "/orders?symbol=NVDA", baseHeaders, now);

  assert.equal(signed["X-Portico-Timestamp"], String(now));
  assert.ok(signed["X-Portico-Signature"]?.startsWith("v1="));
  // Input object must not be mutated
  assert.equal(baseHeaders["X-Portico-Signature"], undefined);

  // Query string stripped in canonical message
  assert.equal(verifyBffSignature("POST", "/orders", signed, now + 15), null);

  const canonical = canonicalBffMessage(now, "post", "/orders?foo=bar", signed);
  assert.equal(
    canonical,
    [
      "v1",
      String(now),
      "POST",
      "/orders",
      "alice",
      "Alice Chen",
      "Data Owner",
      "",
      "true",
      "agent:copilot",
      "user:alice",
      "dlg-42",
    ].join("\n"),
  );
});

test("verifyBffSignature rejects tampered headers, method, path, or secret", () => {
  const now = 1_700_000_100;
  const signed = signBffHeaders(
    "POST",
    "/orders",
    {
      "X-Portico-Principal": "bob",
      "X-Portico-Display-Name": "Bob Rivera",
      "X-Portico-Role": "Data Consumer",
      "X-Portico-Rls-Venue": "IEX",
      "X-Portico-Can-Write": "false",
    },
    now,
  );

  const tamperedWrite = { ...signed, "X-Portico-Can-Write": "true" };
  assert.match(verifyBffSignature("POST", "/orders", tamperedWrite, now) || "", /mismatch/);

  const tamperedRls = { ...signed, "X-Portico-Rls-Venue": "" };
  assert.match(verifyBffSignature("POST", "/orders", tamperedRls, now) || "", /mismatch/);

  assert.match(verifyBffSignature("GET", "/orders", signed, now) || "", /mismatch/);
  assert.match(verifyBffSignature("POST", "/orders/ALG-401/toggle", signed, now) || "", /mismatch/);
  assert.match(verifyBffSignature("POST", "/orders", signed, now, "wrong-secret") || "", /mismatch/);
});

test("verifyBffSignature rejects expired, future-skewed, and non-numeric timestamps", () => {
  const now = 1_700_000_500;
  const signed = signBffHeaders("GET", "/fragment", { "X-Portico-Principal": "alice" }, now);

  // Boundary timestamps still valid
  assert.equal(verifyBffSignature("GET", "/fragment", signed, now + BFF_MAX_SKEW_SECS), null);
  assert.equal(verifyBffSignature("GET", "/fragment", signed, now - BFF_MAX_SKEW_SECS), null);

  // Past window
  assert.match(
    verifyBffSignature("GET", "/fragment", signed, now + BFF_MAX_SKEW_SECS + 1) || "",
    /window/,
  );

  // Future window
  assert.match(
    verifyBffSignature("GET", "/fragment", signed, now - BFF_MAX_SKEW_SECS - 1) || "",
    /window/,
  );

  // Non-numeric timestamp
  assert.match(
    verifyBffSignature("GET", "/fragment", { ...signed, "X-Portico-Timestamp": "abc" }, now) || "",
    /invalid X-Portico-Timestamp/,
  );
});

test("verifyBffSignature rejects missing headers and invalid version prefix", () => {
  const now = 1_700_000_900;
  const signed = signBffHeaders("GET", "/fragment", { "X-Portico-Principal": "alice" }, now);

  assert.match(
    verifyBffSignature("GET", "/fragment", { "X-Portico-Principal": "alice" }, now) || "",
    /missing X-Portico-Timestamp or X-Portico-Signature/,
  );

  const { "X-Portico-Signature": _sig, ...noSig } = signed;
  assert.match(verifyBffSignature("GET", "/fragment", noSig, now) || "", /missing/);

  const { "X-Portico-Timestamp": _ts, ...noTs } = signed;
  assert.match(verifyBffSignature("GET", "/fragment", noTs, now) || "", /missing/);

  assert.match(
    verifyBffSignature("GET", "/fragment", { ...signed, "X-Portico-Signature": "v2=deadbeef" }, now) || "",
    /v1=/,
  );
});

test("case-insensitive header lookup and array-valued IncomingHttpHeaders work for verify and parsePorticoIdentity", () => {
  const now = 1_700_001_000;
  const signed = signBffHeaders(
    "GET",
    "/fragment",
    {
      "x-portico-principal": "carol",
      "X-PORTICO-DISPLAY-NAME": "Carol Vance",
      "x-Portico-Role": "Governance Admin",
      "x-portico-rls-venue": "NYSE",
      "X-PORTICO-CAN-WRITE": "TRUE",
      "x-portico-actor": "agent:auditor",
      "x-portico-subject": "user:carol",
      "x-portico-delegation": "dlg-99",
    },
    now,
  );

  const lowered: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(signed)) {
    lowered[k.toLowerCase()] = k.toLowerCase() === "x-portico-role" ? [v] : v;
  }

  assert.equal(verifyBffSignature("GET", "/fragment", lowered, now), null);

  const ident = parsePorticoIdentity(lowered);
  assert.deepEqual(ident, {
    principal: "carol",
    displayName: "Carol Vance",
    roleBadge: "Governance Admin",
    rlsVenue: "NYSE",
    canWrite: true,
    actor: "agent:auditor",
    subject: "user:carol",
    delegation: "dlg-99",
  });
});

test("parsePorticoIdentity applies defaults and escapeHtml neutralizes XSS vectors", () => {
  assert.deepEqual(parsePorticoIdentity({}), {
    principal: "anonymous",
    displayName: "anonymous",
    roleBadge: "Data Owner",
    rlsVenue: "",
    canWrite: true,
    actor: "",
    subject: "",
    delegation: "",
  });

  const ro = parsePorticoIdentity({ "X-Portico-Principal": "bob", "X-Portico-Can-Write": "false" });
  assert.equal(ro.principal, "bob");
  assert.equal(ro.displayName, "bob");
  assert.equal(ro.canWrite, false);

  assert.equal(
    escapeHtml(`<script>alert("x" & 'y')</script>`),
    "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;",
  );
});

test("PORTICO_BFF_SIGNING_SECRET and PORTICO_VERIFY_BFF_SIGNATURE env vars control signing/verification", () => {
  const prevSecret = process.env.PORTICO_BFF_SIGNING_SECRET;
  const prevVerify = process.env.PORTICO_VERIFY_BFF_SIGNATURE;
  try {
    delete process.env.PORTICO_BFF_SIGNING_SECRET;
    delete process.env.PORTICO_VERIFY_BFF_SIGNATURE;
    assert.equal(bffSigningSecret(), DEFAULT_BFF_SIGNING_SECRET);
    assert.equal(bffSignatureRequired(), true);

    process.env.PORTICO_BFF_SIGNING_SECRET = "rotated-secret-key";
    assert.equal(bffSigningSecret(), "rotated-secret-key");
    const now = 1_700_002_000;
    const signed = signBffHeaders("GET", "/fragment", { "X-Portico-Principal": "alice" }, now);
    assert.equal(verifyBffSignature("GET", "/fragment", signed, now), null);
    assert.match(
      verifyBffSignature("GET", "/fragment", signed, now, DEFAULT_BFF_SIGNING_SECRET) || "",
      /mismatch/,
    );

    process.env.PORTICO_VERIFY_BFF_SIGNATURE = "0";
    assert.equal(bffSignatureRequired(), false);
    assert.equal(verifyBffSignature("GET", "/fragment", {}, now), null);
  } finally {
    if (prevSecret === undefined) delete process.env.PORTICO_BFF_SIGNING_SECRET;
    else process.env.PORTICO_BFF_SIGNING_SECRET = prevSecret;
    if (prevVerify === undefined) delete process.env.PORTICO_VERIFY_BFF_SIGNATURE;
    else process.env.PORTICO_VERIFY_BFF_SIGNATURE = prevVerify;
  }
});
