# Architecture Decision Guide: Portal-Level Extension vs. Vertical Slice

**Audience:** Platform engineers, slice authors, and architects designing features on the Topology 2.5 Portico Portal (`portico-web` + `portico-cli`).  
**Related Docs:** [PORTICO_PORTAL_ARCHITECTURE.md](./PORTICO_PORTAL_ARCHITECTURE.md) · [POLYGLOT_SLICE_GUIDE.md](./POLYGLOT_SLICE_GUIDE.md)

---

## 1. TL;DR Rule of Thumb

> **Default to a Vertical Slice** whenever a feature represents a bounded business capability with its own domain data, independent team/release cadence, polyglot runtime, or reusable workspace portlets.
>
> **Use a Portal-Level Extension (`PortalExtension`)** only when a feature is **portal-wide composition, branding, or cross-slice aggregation** that must read across all registered slices, live `PortalState` kernel primitives (global Cedar evaluator, workflow store, audit ledger, persona registry), and deploy in lockstep with the Portal BFF.

---

## 2. The Three Architectural Layers

Every capability in a Portico deployment belongs in exactly one of three layers:

| Layer | Where It Lives | Ownership | Domain Knowledge? |
|---|---|---|---|
| **1. Core Portal Framework** | `crates/portico-core`, `crates/portico-kernel`, `crates/portico-web`, `crates/portico-arrow`, `runtime/`, `sdk/` | Platform Core Team | **Zero domain/brand strings.** Reusable engines (Cedar, Workflow DAGs, Audit Chain, Shell Chrome, Proxy, Import Maps, Arrow Flight SDK). |
| **2. Portal-Level Extension** | Portal app crate (e.g., `examples/portico-portal/src/{handlers,domain,catalog}.rs`, `static/`, `test-data/`) implementing `PortalExtension` | Portal Host / Experience Team | **Yes — portal-wide.** Branding, personas, workflow definitions/seeds, cross-slice aggregators (e.g., Data Catalog view over all slices), global search indexing, and shell config. |
| **3. Vertical Slice** | `slices/<slice_id>/` (in-repo or standalone repo) with `portico-slice.json` + `policies/<slice_id>.cedar` | Domain / Product Squad | **Yes — single bounded context.** Owns its own UI widgets/fragments, backend service, Cedar namespace, PostgreSQL schema, Valkey prefix, Kafka topics, and Qdrant index. |

---

## 3. Decision Flowchart

```mermaid
flowchart TD
    Start["New Portal Feature / Capability"] --> Q1{"Must it work across ANY<br/>organization/domain with<br/>zero business strings?"}
    Q1 -->|Yes| Core["Core Portal Framework<br/>(portico-core / portico-kernel / portico-web / runtime)"]
    Q1 -->|No| Q2{"Does it own its own<br/>domain persistence, backend<br/>service, or polyglot stack?"}
    Q2 -->|Yes| Slice["Vertical Slice<br/>(slices/&lt;id&gt;/ + portico-slice.json + policies/*.cedar)"]
    Q2 -->|No| Q3{"Should it expose reusable<br/>widgets/portlets on the<br/>Workspace Canvas or be<br/>deployed independently?"}
    Q3 -->|Yes| Slice
    Q3 -->|No| Q4{"Does it primarily aggregate<br/>live PortalState across ALL<br/>slices (Cedar, Workflows,<br/>Search, Personas, Brand)?"}
    Q4 -->|Yes| Ext["Portal-Level Extension<br/>(PortalExtension hooks in portal app)"]
    Q4 -->|No| Slice
```

---

## 4. Side-by-Side Comparison

| Dimension | Portal-Level Extension (`PortalExtension`) | Vertical Slice (`slices/<slice_id>/`) |
|---|---|---|
| **Contract & Discovery** | Rust trait hooks on `PortalExtension` (`extra_routes`, `extra_nav_items`, `extra_widget_entries`, `persona_experiences`, `workflow_definitions`, `search_documents`) | Declarative `portico-slice.json` + `policies/<slice_id>.cedar` auto-discovered by `PlatformKernel` |
| **Deployment Cadence** | Deployed **with the Portal BFF** binary (single release unit) | Deployed **independently** (in-process Roc/Rust or standalone Rust/Python/Node/Go service + K8s manifests) |
| **Language / Runtime** | Rust (Axum SSR/JSON) + optional vanilla ESM scripts in `static/scripts/` | Polyglot: Tier 1 `roc-wc` (Pure Roc 0.1.0), Tier 1B `render-slot` (Python, Node TS, Go, Rust HTMX/Datastar), Tier 2 `scoped-wc`, Tier 3 `iframe` |
| **Cedar Policy Namespace** | Evaluates across **all** slice namespaces via `state.live_evaluator()`; does **not** introduce a new isolated slice namespace | Strictly isolated `policies/<slice_id>.cedar` validated by `portico verify` (cannot `permit` another slice's namespace) |
| **Storage & Resource Isolation** | Reads portal kernel stores (`PortalState`: `WorkflowStore`, `AuditLedger`, `Valkey`, `Search`) and `test-data/` fixtures; no dedicated DB schema | Dedicated PostgreSQL schema, Valkey key prefix, Kafka topics, and Qdrant collection enforced by `portico sync` & `portico verify` |
| **Workspace Mashup Portlets** | Full-page SSR screens or chrome additions only (not pinnable `<portico-slot>` tiles unless backed by a slice) | First-class `<portico-slot>` / `<portico-render-slot>` / `<portico-iframe-slot>` widgets pinnable onto `/workspace`, zoomable, canary-rollout eligible, and RUM-instrumented |
| **BFF Proxy & HMAC Guard** | Runs directly inside the BFF process | Proxied at `/mfe/<slice_id>/*` with automatic `X-Portico-Signature` HMAC-SHA-256 signing and `401` fail-closed enforcement |
| **`portico verify` & `portico doctor`** | Covered by portal unit tests, `load-test-data`, `verify-ui-contract.mjs`, and E2E tests | Explicitly verified per-slice by `portico verify` (manifest, Cedar namespace, SQL isolation, bundle budget, SRI) and probed live by `portico doctor --live` |

---

## 5. When to Choose a Vertical Slice

Implement a feature as a **Vertical Slice** (`portico g slice <name> ...`) when **any** of the following hold:

1. **Bounded Business Domain & Persistence:** The capability owns its own database tables, Parquet/Arrow datasets, cache namespace, or Kafka event topics (e.g., `markets`, `trades_10m`, `venue_depth`, `access_requests`).
2. **Independent Team or Release Lifecycle:** A product squad needs to ship, version, canary-rollout, or roll back the feature without rebuilding or redeploying the Portal BFF.
3. **Polyglot Runtime Requirement:** The backend or fragment renderer uses Python, TypeScript/Node.js, Go, a dedicated Rust Arrow Flight server, or a legacy app in an iframe (e.g., `desk_brief`, `execution_pulse`, `trades_10m`, `legacy_risk`).
4. **Composable Workspace Widgets:** Users should be able to pin, resize, zoom, split-compare, or bus-link widgets from this feature on `/workspace` or persona landing pages (`<portico-slot>`).
5. **Dedicated Cedar Policy Boundary:** The capability introduces its own governed actions (`Action::*`) and resources that should be isolated in their own slice Cedar file and promotable via the SoD Cedar Policy Playground (`/policies`).
6. **Strict Architectural Fitness Enforcement:** You want `portico sync` to generate K8s `NetworkPolicy` / Valkey ACL / Kafka topic manifests and `portico verify` / `portico doctor --live` to enforce zero cross-slice SQL joins and HMAC trust boundaries automatically.

### Examples of Vertical Slices in `examples/portico-portal/`
- `markets` (`roc-wc`): Equities trades table, venue chart, Arrow stream.
- `trades_10m` (`roc-wc` + Rust `trades-10m-svc`): 10M-row Parquet Arrow Flight WebSocket service.
- `venue_depth` (`scoped-wc`): L2 venue order-book depth ladder with canary ring support.
- `desk_brief` (`render-slot` + Python 3 `desk-brief-svc`): Morning desk risk briefing fragments + SSE.
- `execution_pulse` (`render-slot` + Node TS `execution-pulse-svc`): Algo execution blotter + SSE.
- `access_requests` (`roc-wc`): Dataset entitlement request card & approval workflow trigger.
- `legacy_risk` (`iframe`): Sandboxed legacy VaR embed.

---

## 6. When to Choose a Portal-Level Extension (`PortalExtension`)

Implement a feature as a **Portal-Level Extension** inside your portal app when **all** of the following hold:

1. **Cross-Slice Synthesis or Portal-Wide UX:** The view must inspect live state across **all** slices at once — for example, calling `state.live_evaluator()` across every slice's datasets, joining against `state.workflow_store()`, or aggregating `state.registry` metadata.
2. **No Independent Service or Dedicated Schema:** It does not require its own microservice process, standalone database schema, Kafka topics, or independent deployment pipeline.
3. **Portal Host / Governance Ownership:** It belongs to the portal shell experience maintained by the platform/portal host team alongside branding, personas, and global governance navigation.
4. **Fits Cleanly Inside `PortalExtension` Hooks:**
   - `brand` (`PortalBrand` + `static/styles/brand.css`): White-label design tokens, tenant themes, nav label overrides.
   - `persona_experiences()`: Role-tailored landing pages (`/home`, `/home/{persona_id}`).
   - `workflow_definitions()` & `seed_workflows()`: Portal workflow DAG definitions, typed form schemas, and per-persona initial instances loaded from `test-data/`.
   - `extra_routes()` + `extra_nav_items()` + `extra_widget_entries()`: Portal-wide directory/aggregator pages and their CSP-clean client scripts.
   - `search_documents()` & `shell_client_config()`: Global ACL-prefiltered hybrid search indexing and shell configuration.

### Examples of Portal-Level Extensions in `examples/portico-portal/`
- **Branding & Multi-Tenant Theme Tokens:** `caspian_brand()` + `static/styles/brand.css` (`Production`, `Sandbox`, `Meridian`).
- **Persona Landing Experiences (`/home`):** Synthesizes KPIs, health matrices, live workflow tasks, and entitled slice portlets for all 6 personas from `test-data/persona-experiences.json`.
- **Workflow Catalog & Live Seeding:** Loads 8 workflow DAG definitions (`test-data/workflows.json`) and 21 per-persona instances (`test-data/workflow-instances/*.json`).
- **Data Catalog (`/catalog`, `/catalog/{asset_id}`):** Cross-slice asset directory evaluating live Cedar RLS/CLS across every slice's datasets and linking directly to live governance workflows (see Case Study below).

---

## 7. Case Study: Data Catalog (`/catalog`) — Graduating From Extension to Slice #8

The **Data Catalog** in `examples/portico-portal` originally started as a **Portal-Level Extension** (a read-only cross-slice governance overlay over `test-data/data-catalog.json`) and was then **graduated into the 8th Vertical Slice (`examples/portico-portal/slices/data_catalog/`)** once it crossed all four slice graduation thresholds:

1. **Dedicated Cedar Policy Boundary (`policies/data_catalog.cedar`):** Governed steward mutations (`Action::EditGlossary`, `Action::CertifyAsset`) and read-only OBO discovery/lineage (`Action::BrowseCatalog`, `Action::InspectAsset`, `Action::TraceLineage`) isolated in the `data_catalog` namespace, with AI agent mutations strictly forbidden.
2. **Tenant-Isolated Persistence:** Live steward metadata, glossary edits, and asset certifications persisted in Valkey (`portico:t:{tenant}:s:data_catalog:override:{asset_id}`) alongside tamper-evident SHA-256 `AuditLedger` records.
3. **Reusable Composable Workspace Portlets:** Two Tier-2 `scoped-wc` Shadow DOM widgets (`<portico-dq-scorecard>` and `<portico-asset-lineage>`) declared in `slices/data_catalog/portico-slice.json` and pinnable onto `/workspace` (included in the `Governance Watch` workspace template).
4. **Automatic Kernel Discovery (`McpGateway`, `portico sync`, `portico verify`, `portico doctor`):** Declaring `data_catalog` as a slice automatically registers `data_catalog.search_asset`, `data_catalog.inspect_asset`, `data_catalog.trace_lineage`, `data_catalog.edit_glossary`, and `data_catalog.certify_asset` on `McpGateway`, adds manifest-driven sidebar/top navigation, and generates slice-isolated NetworkPolicies, Valkey ACLs, and Import Map entries via `portico sync`.

### General Graduation Criteria for Future Portal Extensions

Promote any Portal-Level Extension to a **Vertical Slice** as soon as any of these requirements emerge:

1. **Dedicated Backend or Persistence:** State moves beyond read-only aggregation into its own PostgreSQL schema, Valkey prefix, Kafka topics, or external registry sync (e.g., OpenMetadata, DataHub, Unity Catalog).
2. **Slice-Specific Write Workflows & Cedar Policies:** Users mutate domain state requiring dedicated slice-namespaced Cedar actions and SoD policy promotion.
3. **Reusable Composable Portlets:** Teams want to pin widgets from the feature onto `/workspace` or persona landing pages as standard `<portico-slot>` tiles.
4. **Independent Team / Polyglot Service:** A dedicated squad owns the capability on an independent deployment cadence or non-Rust runtime.

---

## 8. Anti-Patterns to Avoid

| Anti-Pattern | Why It Hurts | Better Pattern |
|---|---|---|
| **Building business CRUD apps inside `PortalExtension`** | Turns the Portal BFF into a tightly coupled monolith; bypasses `portico verify`, Cedar namespace isolation, and independent deployability. | Scaffold a Vertical Slice with `portico g slice`. |
| **Cross-slice SQL joins or hardcoding another slice's tables inside a slice** | Violates vertical-slice autonomy (and fails `portico verify` static SQL guard). | Publish domain events via the Transactional Outbox / Kafka, or aggregate read-only metadata in a Portal-Level Extension or dedicated read-model slice. |
| **Hardcoding domain data inside Rust code** | Violates the `test-data/` convention and makes fixtures impossible to validate in CI. | Externalize JSON/Parquet fixtures in `test-data/`, register in `test-data/manifest.json`, and validate in `scripts/load-test-data.mjs`. |
| **Putting domain-specific strings into `portico-web` or `runtime/`** | Breaks white-label reusability of the core framework across organizations. | Expose a generic hook on `PortalExtension` (like `extra_nav_items()`) and supply domain values from the portal app or slice manifest. |

---

## 9. Graduation Playbook: Promoting an Extension to a Vertical Slice

When a Portal-Level Extension outgrows the BFF and meets the slice criteria above:

1. **Scaffold the slice:**
   ```bash
   cargo run -p portico-cli -- g slice <slice_id> --lang=<roc|ts|python|rust> --dir examples/portico-portal
   ```
2. **Declare routes & navigation in `slices/<slice_id>/portico-slice.json`:** Move the routes and sidebar item out of `PortalExtension::extra_routes()` / `extra_nav_items()` into `navigation.routes[]` and `navigation.sideNav`.
3. **Author slice-scoped Cedar policies:** Define `slices/<slice_id>/policies/<slice_id>.cedar` with all `Action::*` and resource rules scoped to the `<slice_id>` namespace.
4. **Enforce BFF HMAC trust on any remote service:** Use `crates/portico-arrow` (Rust), `sdk/python/portico_slice_auth.py`, or `sdk/ts/portico-slice-auth.ts` so unsigned direct calls fail closed with `401 ERR_UNTRUSTED_CALLER`.
5. **Sync & verify:**
   ```bash
   cargo run -p portico-cli -- sync examples/portico-portal
   cargo run -p portico-cli -- verify examples/portico-portal
   cargo run -p portico-cli -- doctor examples/portico-portal --live
   ```
