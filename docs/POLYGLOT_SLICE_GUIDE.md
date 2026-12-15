# End-to-End Polyglot Vertical-Slice Guide (`portico` + `roc-forge`)

This walkthrough takes you from zero to a verified, Cedar-governed, cryptographically authenticated vertical slice running inside the **Topology 2.5 Portico Portal** — with **zero Rust BFF boilerplate** required to expose pages, reverse-proxy routes, or Shadow DOM widgets.

> **Unsure whether a new feature should be a Vertical Slice or a Portal-Level Extension (`PortalExtension`)?**  
> Read **[PORTAL_EXTENSION_VS_SLICE.md](./PORTAL_EXTENSION_VS_SLICE.md)** first for the decision flowchart, comparison matrix, and graduation criteria.

---

## 1. Architecture at a Glance

Every vertical slice lives in its own directory (`slices/<slice_id>/`) and declares its entire contract in two files:

| Artifact | Purpose |
|---|---|
| `portico-slice.json` | Single source of truth: slice ID, language/runtime (`roc-wc`, `render-slot`, `scoped-wc`, `iframe`), `service.transport` & `service.upstream`, `service.routeActions`, `navigation.routes[]`, storage/messaging/search quotas, and widget registrations. |
| `policies/<slice_id>.cedar` | Slice-namespaced Cedar RBAC/RLS/CLS + AI Agent OBO policies (`Action::*` and resource prefixes scoped strictly to `<slice_id>`). |

When a portal built on `portico-web` boots, `PortalBuilder` + `PlatformKernel` scans every `portico-slice.json` automatically and wires:

1. **Manifest-Driven Generic SSR Page Routes** (`crates/portico-web/src/pages.rs`) — every path in `navigation.routes[]` (and `/s/<slice_id>`) renders inside the Portal Shell with **zero static Rust page handlers**.
2. **Manifest-Driven Generic BFF Proxy** (`crates/portico-web/src/proxy.rs`) — `/mfe/<slice_id>/*` evaluates Cedar `routeActions`, strips spoofed client headers, computes `X-Portico-Timestamp` + `X-Portico-Signature: v1=<hmac-sha256>`, and forwards HTTP/SSE traffic to `service.upstream`.
3. **Embedded Framework Assets & Browser Import Maps** (`crates/portico-web/src/assets.rs`) — `portico-web` embeds and serves all framework JS runtimes (`runtime/*.js`), modular shell scripts (`runtime/shell/portico-*.js`), brand-neutral styles (`runtime/styles/{tokens,portal}.css`), and vendored Apache Arrow JS (`runtime/vendor/apache-arrow/`), with optional `PORTICO_FRAMEWORK_STATIC_DIR` live dev override, while auto-registering every `roc-wc` / `scoped-wc` / `render-slot` widget declared in the manifest.

---

## 2. Choose Your Slice Runtime Tier

| Tier | Runtime | Best For | Example in `examples/portico-portal` |
|---|---|---|---|
| **Tier 1** | `roc-wc` | Pure Roc 0.1.0 Shadow DOM Web Components (zero hand-written JS, Arrow IPC WebSockets, Elmish `web.Html`/`web.Attr`/`web.Ui`) | `markets`, `access_requests`, `trades_10m` |
| **Tier 1B** | `render-slot` | Server-rendered polyglot HTML fragments (Python 3, TypeScript/Node.js, Go, Rust) with HTMX/Datastar swaps, SSR hydration, and SSE patching | `desk_brief` (Python 3), `execution_pulse` (Node.js TypeScript) |
| **Tier 2** | `scoped-wc` | Isolated vendor ESM bundle loaded via scoped Import Maps | Generated via `portico g slice --runtime=scoped-wc` |
| **Tier 3** | `iframe` | Legacy or untrusted UI sandboxed behind `postMessage` bridge | `legacy_risk` |

---

## 3. Scaffold a New Polyglot Slice with `portico`

### Option A: Native TypeScript / Node.js HTMX/Datastar Slice (`render-slot`)

```bash
cargo run -p portico-cli -- g slice order-blotter \
  --lang=ts \
  --zoomable \
  --dir examples/portico-portal
```

This generates:
- `slices/order_blotter/portico-slice.json` (`implementation: "node"`, `runtime: "render-slot"`, `service.transport: "http"`, `routeActions` for `/fragment`, `/stream`, and mutations)
- `slices/order_blotter/policies/order_blotter.cedar` (namespaced Cedar policies + AI Agent OBO least-privilege rules)
- `slices/order_blotter/service/portico-slice-auth.ts` (shared zero-dep TypeScript BFF HMAC-SHA-256 & Cedar identity SDK from `sdk/ts/portico-slice-auth.ts`)
- `slices/order_blotter/service/server.ts` (zero-dep Node.js TypeScript HTTP + Datastar SSE server importing `./portico-slice-auth.ts` to enforce `X-Portico-Signature` fail-closed with `401 ERR_UNTRUSTED_CALLER`)
- `slices/order_blotter/service/server.test.ts` (Node built-in `node:test` suite)

### Option B: Python 3 HTMX/Datastar Slice (`render-slot`)

```bash
cargo run -p portico-cli -- g slice desk-notes \
  --lang=python \
  --zoomable \
  --dir examples/portico-portal
```

This generates a zero-dependency Python 3 stdlib server (`service/server.py`) paired with the shared `service/portico_slice_auth.py` SDK (`sdk/python/portico_slice_auth.py`) enforcing identical `X-Portico-Signature` HMAC verification and Cedar RLS/write-gating headers.

### Option C: Pure Roc 0.1.0 Web Component Slice (`roc-wc`)

```bash
cargo run -p portico-cli -- g slice risk-limits \
  --lang=roc \
  --resources=postgres,valkey \
  --agent-obo \
  --zoomable \
  --dir examples/portico-portal
```

Generate compiler-managed Roc stdlib stubs (`web.Html`, `web.Attr`, `web.Ui`, `web.PorticoPortal`, `web.PorticoBus`, `web.ArrowBus`) and build:

```bash
cargo run -p roc-forge-cli -- stubs examples/portico-portal --portico
roc check examples/portico-portal/slices/risk_limits/ui/RiskLimitsWidget.roc
roc test  examples/portico-portal/slices/risk_limits/ui/RiskLimitsWidget.roc
```

### Option D: Standalone Slice Repository (`portico new`)

```bash
cargo run -p portico-cli -- new pulse-demo --kind=slice --lang=ts --zoomable --out /tmp/pulse-demo
cargo run -p portico-cli -- verify /tmp/pulse-demo
```

---

## 4. Cryptographic Trust Contract (OIDC JWT + BFF HMAC)

All external requests to the Portal BFF support `Authorization: Bearer <HS256 JWT>` (fail-closed `401 ERR_INVALID_JWT` on invalid/expired/tampered tokens; mint a demo token via `POST /api/auth/token`).

When the Portal BFF proxies a request to any downstream vertical slice, it:
1. Strips any client-supplied `X-Portico-*` headers.
2. Evaluates Cedar RBAC, RLS (`X-Portico-Rls-Venue`), CLS (`X-Portico-Cls-Drop`), and OBO delegation (`X-Portico-Actor`, `X-Portico-Subject`, `X-Portico-Delegation`).
3. Signs the canonical payload with `HMAC-SHA-256` using `PORTICO_BFF_SIGNING_SECRET` and attaches:
   - `X-Portico-Timestamp`: Unix epoch seconds (±300s anti-replay window)
   - `X-Portico-Signature`: `v1=<hex-hmac-sha256>`

Downstream services MUST verify `X-Portico-Signature` before serving fragments, streams, or internal mutations and reject unsigned or tampered direct calls with `401 ERR_UNTRUSTED_CALLER`.

Verify the entire trust chain interactively at any time:
- **In the browser:** Open `http://127.0.0.1:3040/`, expand **Platform Kernel Inspector**, and click **Probe OIDC JWT & BFF HMAC**.
- **From the CLI:** Run `portico doctor examples/portico-portal --live`.

---

## 5. Architectural Fitness & Live Diagnostics (`portico sync`, `portico verify`, `portico doctor`)

```bash
# 1. Deterministically regenerate derived K8s NetworkPolicies, Strimzi CRDs, Valkey ACLs, & Import Maps
cargo run -p portico-cli -- sync examples/portico-portal --dry-run

# 2. Enforce zero cross-slice SQL joins, Cedar namespace isolation, & widget/manifest consistency
cargo run -p portico-cli -- verify examples/portico-portal

# 3. Check local toolchain (cargo, roc, node, python3, docker) + workspace fitness
cargo run -p portico-cli -- doctor examples/portico-portal

# 4. Probe live slice /healthz endpoints AND verify unsigned direct calls fail closed with 401
cargo run -p portico-cli -- doctor examples/portico-portal --live
```

---

## 6. Running the Full Stack & Real Backing Infrastructure

### Single-Command Local Development Stack

```bash
mise run dev-portal
```

Starts all 4 services together:
- `portico-portal` BFF on `http://127.0.0.1:3040`
- `trades-10m-svc` (Rust Arrow Flight Parquet/CSV) on `http://127.0.0.1:4041`
- `desk-brief-svc` (Python 3 HTMX/Datastar) on `http://127.0.0.1:4042`
- `execution-pulse-svc` (Node.js TypeScript HTMX/Datastar) on `http://127.0.0.1:4043`

### Real Backing Stores (PostgreSQL 17, Valkey 8, Qdrant, Redpanda)

```bash
mise run infra-up        # Launch Postgres 17 + Valkey 8 + Qdrant + Redpanda via Docker Compose
mise run verify-infra    # Run real wire-protocol adapter round-trip tests against live containers
mise run infra-down      # Tear down local containers
```

### Full 8-Stage CI Quality Gate

```bash
mise run verify-all
```

Runs workspace Clippy (`-D warnings`), Rust unit/integration tests, native `roc check` + `roc test`, `portico-portal` & `trades-10m-svc` tests, Python 3 `desk_brief` tests, Node.js TypeScript `execution_pulse` tests, JS runtime tests, and `portico verify`.
