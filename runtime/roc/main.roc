# Shared Portico Portal Framework pure-Roc Web Components package manifest.
# Points `web` to compiler-generated FFI stubs under `target/roc-forge/std/`
# (materialized by `roc-forge stubs runtime/roc --portico`).
package [] {
    web: "./target/roc-forge/std/main.roc",
}
