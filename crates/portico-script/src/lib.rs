//! `portico-script`: Governed dual-engine Roc 0.1.0 scripting runtime for Portico portals.
//!
//! Connects `roc-forge-script`, `roc-forge-eval`, and `roc-forge-wasm` to Portico's
//! security & runtime kernel:
//! - [`ScriptStore`] trait + [`InMemoryScriptStore`] (with SHA-256 `.wasm` bytecode cache)
//! - [`CedarScriptExecutor`]: enforces `RevocationStore` (policy epoch + OBO delegation revocation)
//!   before EVERY host capability call, logs every execution into [`AuditLedger`], and dispatches
//!   across `Eval`, `DirectWasm`, and `ComponentWasm` engines!
//! - [`install_workflow_roc_evaluator`]: wires `roc-forge-eval` into
//!   [`portico_core::PredicateExpr::RocScript`] so workflow DAG branches evaluate pure Roc
//!   expressions with fuel & memory caps!

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use portico_core::{
    ActionName, AuditDecision, AuditLedger, DelegationId, Principal, RevocationStore,
    ScriptEngineChoice, ScriptId, ScriptSpec, ScriptSpecError, ScriptStatus, ScriptTierKind,
    ScriptVersion, register_roc_predicate_evaluator,
};
use portico_kernel::ValkeyBackend;
use roc_forge_eval::{Evaluator, eval_expression};
use roc_forge_hir::{Int64Mode, ProjectConfig};
use roc_forge_script::{
    CapabilityProfile, EvalBudget, HostRegistry, ScriptContext, ScriptError, ScriptPipeline,
    ScriptValue, sha256_hex,
};
use roc_forge_wasm::{WasmCompileMode, WasmScriptEngine, compile_wasm};
use serde::{Deserialize, Serialize};

/// Error returned by [`ScriptStore`] and [`CedarScriptExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PorticoScriptError {
    Spec(ScriptSpecError),
    Script(ScriptError),
    NotFound(String),
    NotActive { script_id: String, status: ScriptStatus },
    Unauthorized(String),
}

impl std::fmt::Display for PorticoScriptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spec(e) => write!(f, "{e}"),
            Self::Script(e) => write!(f, "{e}"),
            Self::NotFound(id) => write!(f, "script `{id}` not found"),
            Self::NotActive { script_id, status } => {
                write!(f, "script `{script_id}` is `{}` (must be active)", status.as_str())
            }
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
        }
    }
}

impl std::error::Error for PorticoScriptError {}

impl From<ScriptSpecError> for PorticoScriptError {
    fn from(e: ScriptSpecError) -> Self {
        Self::Spec(e)
    }
}

impl From<ScriptError> for PorticoScriptError {
    fn from(e: ScriptError) -> Self {
        Self::Script(e)
    }
}

/// Request payload to register a new governed Roc script version (starts as `Draft`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegisterScriptRequest {
    pub tenant_id: String,
    pub script_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub source: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub allowed_capabilities: Vec<String>,
}

/// Execution telemetry & output returned by [`CedarScriptExecutor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRunReceipt {
    pub script_id: String,
    pub version: u32,
    pub sha256: String,
    pub engine: String,
    pub function: String,
    pub value: serde_json::Value,
    pub fuel_consumed: u64,
}

/// Abstract persistence store for governed Roc scripts + content-addressed `.wasm` artifact cache.
pub trait ScriptStore: Send + Sync {
    fn put(&self, spec: ScriptSpec) -> Result<ScriptSpec, PorticoScriptError>;
    fn get_latest(&self, tenant_id: &str, script_id: &ScriptId) -> Option<ScriptSpec>;
    fn get_active(&self, tenant_id: &str, script_id: &ScriptId) -> Option<ScriptSpec>;
    fn list(&self, tenant_id: &str) -> Vec<ScriptSpec>;
    fn set_status(
        &self,
        tenant_id: &str,
        script_id: &ScriptId,
        version: ScriptVersion,
        next: ScriptStatus,
    ) -> Result<ScriptSpec, PorticoScriptError>;
    fn get_cached_wasm(&self, cache_key: &str) -> Option<Vec<u8>>;
    fn put_cached_wasm(&self, cache_key: &str, wasm_bytes: &[u8]);
}

/// Thread-safe in-memory [`ScriptStore`] with optional [`ValkeyBackend`] L2 `.wasm` bytecode cache.
#[derive(Default)]
pub struct InMemoryScriptStore {
    scripts: RwLock<BTreeMap<(String, String), Vec<ScriptSpec>>>,
    wasm_cache: RwLock<HashMap<String, Vec<u8>>>,
    valkey: Option<Arc<dyn ValkeyBackend>>,
}

impl InMemoryScriptStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a Valkey backend for L2 caching of compiled `.wasm` binaries keyed by SHA-256.
    #[must_use]
    pub fn with_valkey(mut self, valkey: Arc<dyn ValkeyBackend>) -> Self {
        self.valkey = Some(valkey);
        self
    }
}

impl ScriptStore for InMemoryScriptStore {
    fn put(&self, mut spec: ScriptSpec) -> Result<ScriptSpec, PorticoScriptError> {
        let mut guard = self.scripts.write().expect("ScriptStore RwLock poisoned");
        let versions = guard
            .entry((spec.tenant_id.clone(), spec.id.as_str().to_owned()))
            .or_default();
        let next_ver = versions
            .last()
            .map_or(ScriptVersion::ONE, |prev| prev.version.next());
        spec.version = next_ver;
        versions.push(spec.clone());
        Ok(spec)
    }

    fn get_latest(&self, tenant_id: &str, script_id: &ScriptId) -> Option<ScriptSpec> {
        let guard = self.scripts.read().expect("ScriptStore RwLock poisoned");
        guard
            .get(&(tenant_id.to_owned(), script_id.as_str().to_owned()))
            .and_then(|v| v.last().cloned())
    }

    fn get_active(&self, tenant_id: &str, script_id: &ScriptId) -> Option<ScriptSpec> {
        let guard = self.scripts.read().expect("ScriptStore RwLock poisoned");
        guard
            .get(&(tenant_id.to_owned(), script_id.as_str().to_owned()))
            .and_then(|v| {
                v.iter()
                    .rev()
                    .find(|s| s.status == ScriptStatus::Active)
                    .cloned()
            })
    }

    fn list(&self, tenant_id: &str) -> Vec<ScriptSpec> {
        let guard = self.scripts.read().expect("ScriptStore RwLock poisoned");
        guard
            .iter()
            .filter(|((t, _), _)| t == tenant_id)
            .filter_map(|(_, versions)| versions.last().cloned())
            .collect()
    }

    fn set_status(
        &self,
        tenant_id: &str,
        script_id: &ScriptId,
        version: ScriptVersion,
        next: ScriptStatus,
    ) -> Result<ScriptSpec, PorticoScriptError> {
        let mut guard = self.scripts.write().expect("ScriptStore RwLock poisoned");
        let versions = guard
            .get_mut(&(tenant_id.to_owned(), script_id.as_str().to_owned()))
            .ok_or_else(|| PorticoScriptError::NotFound(script_id.as_str().to_owned()))?;
        let target = versions
            .iter_mut()
            .find(|s| s.version == version)
            .ok_or_else(|| PorticoScriptError::NotFound(format!("{script_id}@{version}")))?;
        target.transition(next)?;
        Ok(target.clone())
    }

    fn get_cached_wasm(&self, cache_key: &str) -> Option<Vec<u8>> {
        if let Ok(guard) = self.wasm_cache.read()
            && let Some(hit) = guard.get(cache_key)
        {
            return Some(hit.clone());
        }
        if let Some(vk) = &self.valkey
            && let Ok(Some(hex_str)) = vk.get(&format!("portico:script:wasm:{cache_key}"))
            && let Some(bytes) = decode_hex(&hex_str)
        {
            if let Ok(mut guard) = self.wasm_cache.write() {
                guard.insert(cache_key.to_owned(), bytes.clone());
            }
            return Some(bytes);
        }
        None
    }

    fn put_cached_wasm(&self, cache_key: &str, wasm_bytes: &[u8]) {
        if let Ok(mut guard) = self.wasm_cache.write() {
            guard.insert(cache_key.to_owned(), wasm_bytes.to_vec());
        }
        if let Some(vk) = &self.valkey {
            let _ = vk.set(
                &format!("portico:script:wasm:{cache_key}"),
                &encode_hex(wasm_bytes),
                Some(3600),
            );
        }
    }
}

/// Installs the pure fuel-bounded `roc-forge-eval` expression evaluator into
/// [`portico_core::PredicateExpr::RocScript`]. Safe to call multiple times (idempotent).
pub fn install_workflow_roc_evaluator() {
    register_roc_predicate_evaluator(|source, state_json, max_steps| {
        evaluate_roc_workflow_predicate(source, state_json, max_steps).unwrap_or(false)
    });
}

/// Validates a pure Roc 0.1.0 workflow predicate expression without executing it.
pub fn validate_roc_workflow_predicate(expr_src: &str) -> Result<String, ScriptError> {
    let wrapped = format!("module [__pred]\n\n__pred = |state| {expr_src}\n");
    let auth = ScriptPipeline::from_source("WorkflowPredicate", wrapped)
        .verify(&ProjectConfig::default(), Int64Mode::Number)?
        .authorize(CapabilityProfile::Pure)?;
    Ok(auth.sha256().to_owned())
}

/// Evaluates a pure Roc 0.1.0 workflow predicate against workflow `state_json` with fuel capping.
pub fn evaluate_roc_workflow_predicate(
    expr_src: &str,
    state_json: &str,
    max_steps: u64,
) -> Result<bool, ScriptError> {
    let parsed: serde_json::Value =
        serde_json::from_str(state_json).unwrap_or(serde_json::Value::Null);
    let mut bindings = BTreeMap::new();
    bindings.insert("state".to_owned(), ScriptValue::from_json(&parsed));
    let budget = EvalBudget {
        max_steps: max_steps.max(100),
        ..EvalBudget::pure_default()
    };
    let outcome = eval_expression(expr_src, &bindings, budget)?;
    match outcome.value {
        ScriptValue::Bool(b) => Ok(b),
        other => Err(ScriptError::TypeMismatch {
            expected: "Bool".to_owned(),
            found: other.to_string(),
            context: "workflow PredicateExpr::RocScript".to_owned(),
        }),
    }
}

/// Cedar + Revocation + Audit-enforcing dual-engine Roc script runtime for Portico.
pub struct CedarScriptExecutor {
    store: Arc<dyn ScriptStore>,
    revocations: Arc<RevocationStore>,
    audit: Arc<AuditLedger>,
    wasm_engine: Arc<WasmScriptEngine>,
}

impl CedarScriptExecutor {
    /// Creates a new governed executor and automatically wires `PredicateExpr::RocScript`.
    pub fn new(
        store: Arc<dyn ScriptStore>,
        revocations: Arc<RevocationStore>,
        audit: Arc<AuditLedger>,
    ) -> Result<Self, PorticoScriptError> {
        install_workflow_roc_evaluator();
        let wasm_engine = Arc::new(WasmScriptEngine::new()?);
        Ok(Self {
            store,
            revocations,
            audit,
            wasm_engine,
        })
    }

    pub fn store(&self) -> &Arc<dyn ScriptStore> {
        &self.store
    }

    /// Statically verifies syntax, types, and static capability allowlist, then registers a
    /// new immutable `Draft` revision in the store and logs an audit record.
    pub fn register_draft(
        &self,
        principal: &Principal,
        req: RegisterScriptRequest,
    ) -> Result<ScriptSpec, PorticoScriptError> {
        let id = ScriptId::parse(&req.script_id)?;
        if req.source.trim().is_empty() {
            return Err(ScriptSpecError::EmptySource.into());
        }
        let engine = if req.engine.is_empty() {
            ScriptEngineChoice::Eval
        } else {
            req.engine.parse()?
        };
        let tier = match req.tier.trim().to_ascii_lowercase().as_str() {
            "portal_hosted" | "hosted" => ScriptTierKind::PortalHosted,
            "data_udf" | "udf" => ScriptTierKind::DataUdf,
            _ => ScriptTierKind::Pure,
        };
        let profile = build_capability_profile(tier, &req.allowed_capabilities);

        // Compile-time typestate verification: Unverified -> Verified -> Authorized
        let authorized = ScriptPipeline::from_source(id.as_str(), &req.source)
            .verify(&ProjectConfig::default(), Int64Mode::Number)?
            .authorize(profile)?;

        let spec = ScriptSpec {
            tenant_id: req.tenant_id,
            id,
            version: ScriptVersion::ONE,
            name: req.name,
            description: req.description,
            source: req.source,
            sha256: authorized.sha256().to_owned(),
            tier,
            engine,
            allowed_capabilities: req.allowed_capabilities,
            status: ScriptStatus::Draft,
            created_by: principal.actor_id().to_owned(),
        };
        let saved = self.store.put(spec)?;
        self.audit.record_for_principal(
            principal,
            ActionName::parse("script.register").expect("valid action"),
            format!("script:{}:{}", saved.id, saved.version),
            AuditDecision::Allow,
            vec!["portico-script-register".to_owned()],
            format!("registered draft sha256={}", &saved.sha256[..12]),
        );
        Ok(saved)
    }

    /// Promotes a `Draft` script version to `Active` and logs the governance promotion.
    pub fn promote_active(
        &self,
        principal: &Principal,
        tenant_id: &str,
        script_id: &ScriptId,
        version: ScriptVersion,
    ) -> Result<ScriptSpec, PorticoScriptError> {
        let updated = self
            .store
            .set_status(tenant_id, script_id, version, ScriptStatus::Active)?;
        self.audit.record_for_principal(
            principal,
            ActionName::parse("script.promote").expect("valid action"),
            format!("script:{}:{}", updated.id, updated.version),
            AuditDecision::Allow,
            vec!["portico-script-promote".to_owned()],
            format!("promoted to Active sha256={}", &updated.sha256[..12]),
        );
        Ok(updated)
    }

    /// Executes an active registered script (or dry-runs a draft when `allow_draft` is true),
    /// binding `RevocationStore` directly into `HostRegistry` so mid-flight OBO revocations
    /// fail closed with `ERR_DELEGATION_REVOKED`, and logging the receipt into `AuditLedger`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_registered(
        &self,
        principal: &Principal,
        issued_epoch: u64,
        delegation_id: Option<&DelegationId>,
        tenant_id: &str,
        script_id: &ScriptId,
        func_name: &str,
        args: &[ScriptValue],
        host: HostRegistry,
        budget: EvalBudget,
        allow_draft: bool,
    ) -> Result<ScriptRunReceipt, PorticoScriptError> {
        let spec = if allow_draft {
            self.store.get_latest(tenant_id, script_id)
        } else {
            self.store.get_active(tenant_id, script_id)
        }
        .ok_or_else(|| PorticoScriptError::NotFound(script_id.as_str().to_owned()))?;

        if !allow_draft && spec.status != ScriptStatus::Active {
            return Err(PorticoScriptError::NotActive {
                script_id: spec.id.as_str().to_owned(),
                status: spec.status,
            });
        }

        // 1. Pre-flight revocation check (fails closed immediately if delegation or epoch revoked).
        if let Err(cap_err) = self.revocations.check(issued_epoch, delegation_id) {
            self.audit.record_for_principal(
                principal,
                ActionName::parse("script.execute").expect("valid action"),
                format!("script:{}:{}", spec.id, spec.version),
                AuditDecision::Deny,
                vec!["portico-revocation-gate".to_owned()],
                cap_err.to_string(),
            );
            return Err(ScriptError::Revoked {
                reason: cap_err.to_string(),
            }
            .into());
        }

        // 2. Bind revocation gate into HostRegistry so EVERY host call re-verifies OBO status.
        let rev_arc = Arc::clone(&self.revocations);
        let del_clone = delegation_id.cloned();
        let guarded_host = host.with_revocation_check(move || {
            rev_arc
                .check(issued_epoch, del_clone.as_ref())
                .map_err(|err| ScriptError::Revoked {
                    reason: err.to_string(),
                })
        });

        let profile = build_capability_profile(spec.tier, &spec.allowed_capabilities);
        let authorized = ScriptPipeline::from_source(spec.id.as_str(), &spec.source)
            .verify(&ProjectConfig::default(), Int64Mode::Number)?
            .authorize(profile)?;

        let ctx = ScriptContext {
            tenant_id: tenant_id.to_owned(),
            principal_id: principal.actor_id().to_owned(),
            ..ScriptContext::default()
        };

        let run_result: Result<(ScriptValue, u64), ScriptError> = match spec.engine {
            ScriptEngineChoice::Eval => {
                let mut eval = Evaluator::new(&guarded_host, &ctx, budget);
                eval.load_module(&authorized)
                    .and_then(|env| eval.call_function(&env, func_name, args))
                    .map(|out| (out.value, out.steps_consumed))
            }
            ScriptEngineChoice::DirectWasm => {
                let cache_key = format!("direct:{}", spec.sha256);
                let wasm_bytes = if let Some(b) = self.store.get_cached_wasm(&cache_key) {
                    b
                } else {
                    let art = compile_wasm(
                        &authorized,
                        &ProjectConfig::default(),
                        WasmCompileMode::Direct,
                    )?;
                    self.store.put_cached_wasm(&cache_key, &art.bytes);
                    art.bytes
                };
                if args.iter().any(|a| matches!(a, ScriptValue::F64(_))) {
                    let f64_args: Vec<f64> = args
                        .iter()
                        .map(|a| match a {
                            ScriptValue::F64(v) => *v,
                            #[allow(clippy::cast_precision_loss)]
                            ScriptValue::I64(v) => *v as f64,
                            _ => 0.0,
                        })
                        .collect();
                    self.wasm_engine
                        .call_core_f64(&wasm_bytes, func_name, &f64_args, guarded_host, ctx, budget)
                        .map(|(v, fuel)| (ScriptValue::F64(v), fuel))
                } else {
                    let i64_args: Vec<i64> = args
                        .iter()
                        .map(|a| match a {
                            ScriptValue::I64(v) => *v,
                            ScriptValue::Bool(b) => i64::from(*b),
                            _ => 0,
                        })
                        .collect();
                    self.wasm_engine
                        .call_core_i64(&wasm_bytes, func_name, &i64_args, guarded_host, ctx, budget)
                        .map(|(v, fuel)| (ScriptValue::I64(v), fuel))
                }
            }
            ScriptEngineChoice::ComponentWasm => {
                let cache_key = format!("wasip2:{}", spec.sha256);
                let wasm_bytes = if let Some(b) = self.store.get_cached_wasm(&cache_key) {
                    b
                } else {
                    let art = compile_wasm(
                        &authorized,
                        &ProjectConfig::default(),
                        WasmCompileMode::RustWasiP2,
                    )?;
                    self.store.put_cached_wasm(&cache_key, &art.bytes);
                    art.bytes
                };
                self.wasm_engine
                    .call_component_json(&wasm_bytes, func_name, args, budget)
                    .map(|out| (out.value, out.fuel_consumed))
            }
        };

        match run_result {
            Ok((val, fuel_consumed)) => {
                self.audit.record_for_principal(
                    principal,
                    ActionName::parse("script.execute").expect("valid action"),
                    format!("script:{}:{}", spec.id, spec.version),
                    AuditDecision::Allow,
                    vec![format!("engine:{}", spec.engine.as_str())],
                    format!(
                        "fn={func_name} sha256={} fuel={fuel_consumed}",
                        &spec.sha256[..12]
                    ),
                );
                Ok(ScriptRunReceipt {
                    script_id: spec.id.as_str().to_owned(),
                    version: spec.version.get(),
                    sha256: spec.sha256,
                    engine: spec.engine.as_str().to_owned(),
                    function: func_name.to_owned(),
                    value: val.to_json(),
                    fuel_consumed,
                })
            }
            Err(err) => {
                self.audit.record_for_principal(
                    principal,
                    ActionName::parse("script.execute").expect("valid action"),
                    format!("script:{}:{}", spec.id, spec.version),
                    AuditDecision::Deny,
                    vec![err.code().to_owned()],
                    err.to_string(),
                );
                Err(err.into())
            }
        }
    }

    /// Evaluates an ad-hoc pure Roc snippet (dry-run preview in Script Studio) with strict
    /// `CapabilityProfile::Pure` and audit logging.
    pub fn dry_run_pure(
        &self,
        principal: &Principal,
        source: &str,
        func_name: &str,
        args: &[ScriptValue],
        budget: EvalBudget,
    ) -> Result<ScriptRunReceipt, PorticoScriptError> {
        let authorized = ScriptPipeline::from_source("DryRun", source)
            .verify(&ProjectConfig::default(), Int64Mode::Number)?
            .authorize(CapabilityProfile::Pure)?;
        let host = HostRegistry::empty();
        let ctx = ScriptContext {
            principal_id: principal.actor_id().to_owned(),
            ..ScriptContext::default()
        };
        let mut eval = Evaluator::new(&host, &ctx, budget);
        let env = eval.load_module(&authorized)?;
        let out = eval.call_function(&env, func_name, args)?;
        let digest = sha256_hex(source.as_bytes());
        self.audit.record_for_principal(
            principal,
            ActionName::parse("script.dry_run").expect("valid action"),
            format!("script:dry_run:{}", &digest[..12]),
            AuditDecision::Allow,
            vec!["engine:eval".to_owned()],
            format!("fn={func_name} steps={}", out.steps_consumed),
        );
        Ok(ScriptRunReceipt {
            script_id: "dry_run".to_owned(),
            version: 0,
            sha256: digest,
            engine: "eval".to_owned(),
            function: func_name.to_owned(),
            value: out.value.to_json(),
            fuel_consumed: out.steps_consumed,
        })
    }
}

fn build_capability_profile(tier: ScriptTierKind, allowed: &[String]) -> CapabilityProfile {
    match tier {
        ScriptTierKind::Pure | ScriptTierKind::DataUdf => CapabilityProfile::Pure,
        ScriptTierKind::PortalHosted => CapabilityProfile::allow_list(allowed.iter().cloned()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(hi, 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use portico_core::{PredicateExpr, UserId};
    use portico_kernel::InMemoryValkeyBackend;

    use super::*;

    fn test_principal() -> Principal {
        Principal::Human(UserId::parse("alice").expect("valid user"))
    }

    #[test]
    fn workflow_predicate_roc_script_evaluates_with_fuel_cap() {
        install_workflow_roc_evaluator();
        let pred = PredicateExpr::RocScript {
            source: r#"state.notional > 1000000 and state.desk == "rates""#.to_owned(),
            max_steps: 10_000,
        };
        assert!(pred.evaluate(r#"{"notional": 2500000, "desk": "rates"}"#));
        assert!(!pred.evaluate(r#"{"notional": 500000, "desk": "rates"}"#));
        assert!(!pred.evaluate(r#"{"notional": 2500000, "desk": "equities"}"#));
        assert!(validate_roc_workflow_predicate("state.score >= 95").is_ok());
    }

    #[test]
    fn cedar_script_executor_governs_lifecycle_wasm_cache_and_obo_revocation() {
        let valkey = Arc::new(InMemoryValkeyBackend::new());
        let store = Arc::new(InMemoryScriptStore::new().with_valkey(valkey));
        let revocations = Arc::new(RevocationStore::new());
        let audit = Arc::new(AuditLedger::new());
        let executor = CedarScriptExecutor::new(store, Arc::clone(&revocations), Arc::clone(&audit))
            .expect("executor");
        let alice = test_principal();

        // 1. Register a pure DirectWasm script as Draft
        let draft = executor
            .register_draft(
                &alice,
                RegisterScriptRequest {
                    tenant_id: "acme".to_owned(),
                    script_id: "risk.fee_calc".to_owned(),
                    name: "Fee Calculator".to_owned(),
                    description: "Tiered fee".to_owned(),
                    source: "module [fee]\nfee : I64 -> I64\nfee = |x| if x > 100 { x * 2 } else { x + 5 }\n"
                        .to_owned(),
                    tier: "pure".to_owned(),
                    engine: "direct_wasm".to_owned(),
                    allowed_capabilities: Vec::new(),
                },
            )
            .expect("register draft");
        assert_eq!(draft.status, ScriptStatus::Draft);
        assert_eq!(draft.version.get(), 1);

        // Cannot execute as active while still Draft
        let err = executor
            .execute_registered(
                &alice,
                revocations.current_epoch(),
                None,
                "acme",
                &draft.id,
                "fee",
                &[ScriptValue::I64(200)],
                HostRegistry::empty(),
                EvalBudget::portal_default(),
                false,
            )
            .expect_err("draft must not execute in active mode");
        assert!(matches!(err, PorticoScriptError::NotFound(_)));

        // Promote to Active -> executes via DirectWasm and caches bytecode in Valkey
        let active = executor
            .promote_active(&alice, "acme", &draft.id, draft.version)
            .expect("promote active");
        assert_eq!(active.status, ScriptStatus::Active);

        let receipt = executor
            .execute_registered(
                &alice,
                revocations.current_epoch(),
                None,
                "acme",
                &draft.id,
                "fee",
                &[ScriptValue::I64(200)],
                HostRegistry::empty(),
                EvalBudget::portal_default(),
                false,
            )
            .expect("active DirectWasm executes");
        assert_eq!(receipt.value, serde_json::json!(400));
        assert_eq!(receipt.engine, "direct_wasm");

        // 2. Revoking an OBO delegation fails closed with ERR_DELEGATION_REVOKED
        let del_id = DelegationId::parse("del-script-001").expect("valid del id");
        revocations.revoke_delegation(del_id.clone());
        let rev_err = executor
            .execute_registered(
                &alice,
                revocations.current_epoch(),
                Some(&del_id),
                "acme",
                &draft.id,
                "fee",
                &[ScriptValue::I64(200)],
                HostRegistry::empty(),
                EvalBudget::portal_default(),
                false,
            )
            .expect_err("revoked delegation must fail closed");
        assert!(matches!(
            rev_err,
            PorticoScriptError::Script(ScriptError::Revoked { .. })
        ));
        let chain = audit.verify_chain();
        assert!(chain.valid, "audit hash chain must remain cryptographically valid");
        assert!(
            chain.checked_records >= 4,
            "all register/promote/exec/deny events must be audited"
        );
    }
}
