# `portico`

Domain-neutral **Topology 2.5 Web & Vertical-Slice Micro-Frontend Portal Framework** in Rust & pure Roc 0.1.0 (compiled via [`roc-forge`](../roc-forge)).

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `portico-core` | Zero-dependency core primitives: Cedar OBO auth, typestate capabilities, DAG workflow engine, typed forms, feature flags, control-plane bus, `portico-slice.json` manifests, JSON/YAML parsers |
| `portico-kernel` | Zero-dependency runtime kernel & real adapters: PostgreSQL (`ScopedPg` + Outbox), Valkey (`ScopedValkey`), Kafka/Redpanda (`ScopedKafka` + CloudEvents), Qdrant (`HybridSearchEngine`), MCP Gateway, OIDC/Ed25519/HMAC trust, `PostgresWorkflowStore` |
| `portico-agent` | Governed AI Agent runtime: streaming tool use, autonomous mandates, durable HITL pause/resume, budget enforcement, W3C traces (`portico-agent-worker`) |
| `portico-arrow` | Optional Apache Arrow IPC WebSocket framing & BFF HMAC-SHA-256 Axum extractors |
| `portico-web` | Reusable Axum BFF, `PortalBuilder`, `PortalExtension` trait, rotating CSP nonces, CSRF guard, embedded shell JS/CSS with SHA-256 SRI, pure-Roc SSR consoles |
| `portico-cli` | `portico` CLI (`new`, `g slice|widget|persona|workflow`, `sync` K8s/Kustomize/Helm/Strimzi v1, `verify`, `doctor`) |

## Quickstart

```bash
mise run lint
mise run test
mise run install
portico new my-portal --kind portal
```
