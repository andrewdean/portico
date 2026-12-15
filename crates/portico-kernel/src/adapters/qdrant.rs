//! Real Qdrant HTTP/1.1 REST adapter implementing `SearchBackend`.
//!
//! Communicates with Qdrant (`QDRANT_URL`, e.g. `http://127.0.0.1:6333`):
//! - `PUT /collections/{name}` to provision the `portico_portal_v1` collection
//! - `PUT /collections/{name}/points?wait=true` with a deterministic 16-dim dense vector and
//!   full `SearchDocument` payload (including `allowed_principals` and `facets`)
//! - `POST /collections/{name}/points/delete?wait=true` for deletions
//! - `POST /collections/{name}/points/scroll` for collection reads
//! - Local write-through mirror so reads remain resilient even during transient Qdrant restarts

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use portico_core::{ActionName, DatasetId, SliceId};

use crate::adapters::crypto::sha256;
use crate::adapters::http_client::{HttpEndpoint, send_http1};
use crate::json_util::write_escaped_str;
use crate::search::{QDRANT_COLLECTION_NAME, SearchBackend, SearchDocument};

/// Validated Qdrant HTTP REST configuration (API key redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct QdrantConfig {
    endpoint: HttpEndpoint,
    collection: String,
    api_key: Option<String>,
    timeout: Duration,
}

impl fmt::Debug for QdrantConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QdrantConfig")
            .field("endpoint", &self.endpoint.redacted_url())
            .field("collection", &self.collection)
            .field("has_api_key", &self.api_key.is_some())
            .finish_non_exhaustive()
    }
}

const DEFAULT_QDRANT_PORT: u16 = 6333;
const DEFAULT_QDRANT_TIMEOUT: Duration = Duration::from_secs(3);
const QDRANT_HYDRATE_SCROLL_LIMIT: usize = 256;

impl QdrantConfig {
    /// Parses a Qdrant HTTP REST endpoint URL (e.g. `http://127.0.0.1:6333`).
    pub fn parse_url(raw: &str) -> Result<Self, String> {
        Ok(Self {
            endpoint: HttpEndpoint::parse(raw, DEFAULT_QDRANT_PORT)?,
            collection: QDRANT_COLLECTION_NAME.to_owned(),
            api_key: None,
            timeout: DEFAULT_QDRANT_TIMEOUT,
        })
    }

    /// Overrides the target Qdrant collection name (defaults to `portico_portal_v1`).
    #[must_use]
    pub fn with_collection(mut self, collection: impl Into<String>) -> Self {
        self.collection = collection.into();
        self
    }

    /// Attaches an optional Qdrant `api-key` header.
    #[must_use]
    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        let k = key.into();
        if !k.trim().is_empty() {
            self.api_key = Some(k);
        }
        self
    }

    /// Returns the redacted endpoint URL.
    pub fn redacted_url(&self) -> String {
        format!("{}/collections/{}", self.endpoint.redacted_url(), self.collection)
    }
}

/// Real Qdrant HTTP/1.1 REST `SearchBackend` with write-through local mirror.
#[derive(Debug, Clone)]
pub struct QdrantSearchBackend {
    config: QdrantConfig,
    mirror: Arc<RwLock<BTreeMap<String, SearchDocument>>>,
}

impl QdrantSearchBackend {
    /// Creates a new `QdrantSearchBackend` targeting the configured Qdrant HTTP endpoint.
    pub fn new(config: QdrantConfig) -> Self {
        Self {
            config,
            mirror: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Returns the redacted Qdrant collection URL.
    pub fn redacted_url(&self) -> String {
        self.config.redacted_url()
    }

    /// Probes Qdrant readiness via `GET /readyz`.
    pub fn ping(&self) -> Result<(), String> {
        let headers = self.auth_headers(false);
        let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = send_http1(
            &self.config.endpoint,
            "GET",
            "/readyz",
            &hdr_refs,
            None,
            self.config.timeout,
        )?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(format!("Qdrant /readyz returned HTTP {}", resp.status))
        }
    }

    /// Provisions the collection via `PUT /collections/{name}` (idempotent: HTTP 200 or 409).
    pub fn ensure_collection(&self) -> Result<(), String> {
        let path = format!("/collections/{}", self.config.collection);
        let body = r#"{"vectors":{"size":16,"distance":"Cosine"}}"#;
        let headers = self.auth_headers(true);
        let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = send_http1(
            &self.config.endpoint,
            "PUT",
            &path,
            &hdr_refs,
            Some(body),
            self.config.timeout,
        )?;
        if (200..300).contains(&resp.status) || resp.status == 409 {
            Ok(())
        } else {
            Err(format!(
                "Qdrant PUT {path} failed with HTTP {}: {}",
                resp.status, resp.body
            ))
        }
    }

    /// Hydrates the local write-through mirror from Qdrant via
    /// `POST /collections/{name}/points/scroll` (useful after cold restart against persistent Qdrant).
    pub fn hydrate_from_remote(&self) -> Result<usize, String> {
        let path = format!("/collections/{}/points/scroll", self.config.collection);
        let body = format!(
            r#"{{"limit":{QDRANT_HYDRATE_SCROLL_LIMIT},"with_payload":true,"with_vector":false}}"#
        );
        let headers = self.auth_headers(true);
        let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = send_http1(
            &self.config.endpoint,
            "POST",
            &path,
            &hdr_refs,
            Some(&body),
            self.config.timeout,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "Qdrant scroll {path} failed with HTTP {}: {}",
                resp.status, resp.body
            ));
        }

        let docs = parse_qdrant_scroll_docs(&resp.body);
        let count = docs.len();
        if let Ok(mut guard) = self.mirror.write() {
            for doc in docs {
                guard.insert(doc.id.clone(), doc);
            }
        }
        Ok(count)
    }

    fn auth_headers(&self, json_body: bool) -> Vec<(&'static str, String)> {
        let mut h = Vec::new();
        if json_body {
            h.push(("Content-Type", "application/json".to_owned()));
        }
        h.push(("Accept", "application/json".to_owned()));
        if let Some(key) = &self.config.api_key {
            h.push(("api-key", key.clone()));
        }
        h
    }
}

impl SearchBackend for QdrantSearchBackend {
    fn upsert(&self, doc: SearchDocument) {
        let path = format!("/collections/{}/points?wait=true", self.config.collection);
        let body = serialize_qdrant_upsert(&doc);
        let headers = self.auth_headers(true);
        let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let _ = send_http1(
            &self.config.endpoint,
            "PUT",
            &path,
            &hdr_refs,
            Some(&body),
            self.config.timeout,
        );

        if let Ok(mut guard) = self.mirror.write() {
            guard.insert(doc.id.clone(), doc);
        }
    }

    fn delete(&self, id: &str) -> bool {
        let path = format!(
            "/collections/{}/points/delete?wait=true",
            self.config.collection
        );
        let point_id = deterministic_point_id(id);
        let body = format!("{{\"points\":[{point_id}]}}");
        let headers = self.auth_headers(true);
        let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let remote_ok = send_http1(
            &self.config.endpoint,
            "POST",
            &path,
            &hdr_refs,
            Some(&body),
            self.config.timeout,
        )
        .is_ok_and(|r| (200..300).contains(&r.status));

        let local_removed = self
            .mirror
            .write()
            .ok()
            .is_some_and(|mut g| g.remove(id).is_some());
        local_removed || remote_ok
    }

    fn all_documents(&self) -> Vec<SearchDocument> {
        self.mirror
            .read()
            .ok()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }
}

fn deterministic_point_id(doc_id: &str) -> u64 {
    let digest = sha256(doc_id.as_bytes());
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]) & 0x7fff_ffff_ffff_ffff
}

fn deterministic_dense_vec(doc: &SearchDocument) -> [f32; 16] {
    let mut input = String::new();
    input.push_str(&doc.title);
    input.push(' ');
    input.push_str(&doc.body);
    let digest = sha256(input.as_bytes());
    let mut vec = [0.0f32; 16];
    let mut norm_sq = 0.0f32;
    for (idx, slot) in vec.iter_mut().enumerate() {
        let pair = u16::from_be_bytes([digest[idx * 2], digest[idx * 2 + 1]]);
        let centered = (f32::from(pair) / 32_768.0) - 1.0;
        *slot = centered;
        norm_sq += centered * centered;
    }
    let norm = norm_sq.sqrt().max(1e-6);
    for slot in &mut vec {
        *slot /= norm;
    }
    vec
}

fn serialize_qdrant_upsert(doc: &SearchDocument) -> String {
    let point_id = deterministic_point_id(&doc.id);
    let vec = deterministic_dense_vec(doc);

    let mut out = String::from("{\"points\":[{\"id\":");
    let _ = write!(out, "{point_id},\"vector\":[");
    for (idx, val) in vec.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{val:.5}");
    }
    out.push_str("],\"payload\":{\"doc_id\":");
    write_escaped_str(&mut out, &doc.id);
    out.push_str(",\"slice_id\":");
    write_escaped_str(&mut out, doc.slice_id.as_str());
    out.push_str(",\"entity_type\":");
    write_escaped_str(&mut out, &doc.entity_type);
    out.push_str(",\"title\":");
    write_escaped_str(&mut out, &doc.title);
    out.push_str(",\"body\":");
    write_escaped_str(&mut out, &doc.body);
    out.push_str(",\"allowed_principals\":[");
    for (idx, p) in doc.allowed_principals.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(&mut out, p);
    }
    out.push_str("],\"deep_link_route\":");
    write_escaped_str(&mut out, &doc.deep_link_route);
    out.push_str(",\"facets\":{");
    for (idx, (k, v)) in doc.facets.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(&mut out, k);
        out.push(':');
        write_escaped_str(&mut out, v);
    }
    out.push_str("},\"multi_facets\":{");
    for (idx, (k, vals)) in doc.metadata.multi_facets.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(&mut out, k);
        out.push_str(":[");
        for (v_idx, v) in vals.iter().enumerate() {
            if v_idx > 0 {
                out.push(',');
            }
            write_escaped_str(&mut out, v);
        }
        out.push(']');
    }
    out.push_str("},\"is_authoritative_sor\":");
    out.push_str(if doc.metadata.is_authoritative_sor {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"is_certified\":");
    out.push_str(if doc.metadata.is_certified {
        "true"
    } else {
        "false"
    });
    if let Some(dq) = doc.metadata.dq_score {
        let _ = write!(out, ",\"dq_score\":{dq}");
    }
    out.push_str("}}]}");
    out
}

fn extract_json_str(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = obj.find(&needle)? + needle.len();
    let rest = obj[start..].trim_start().strip_prefix(':')?.trim_start();
    let bytes = rest.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some(out),
            b'\\' if i + 1 < bytes.len() => {
                i += 1;
                match bytes[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(char::from(other)),
                }
            }
            other => out.push(char::from(other)),
        }
        i += 1;
    }
    None
}

fn extract_json_str_array(obj: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let Some(pos) = obj.find(&needle) else {
        return Vec::new();
    };
    let rest = obj[pos + needle.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':').map(str::trim_start) else {
        return Vec::new();
    };
    let Some(rest) = rest.strip_prefix('[') else {
        return Vec::new();
    };
    let Some(end) = rest.find(']') else {
        return Vec::new();
    };
    let inner = &rest[..end];
    let mut out = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut item = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        item.push(esc);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    item.push(ch);
                }
            }
            out.push(item);
        }
    }
    out
}

fn parse_qdrant_scroll_docs(body: &str) -> Vec<SearchDocument> {
    let mut docs = Vec::new();
    let mut cursor = body;
    while let Some(idx) = cursor.find("\"payload\"") {
        cursor = &cursor[idx + "\"payload\"".len()..];
        let Some(open) = cursor.find('{') else {
            break;
        };
        let payload_slice = &cursor[open..];
        // Find matching closing brace for payload object
        let mut depth = 0usize;
        let mut in_str = false;
        let mut escaped = false;
        let mut end_idx = None;
        for (pos, ch) in payload_slice.char_indices() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else {
                match ch {
                    '"' => in_str = true,
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end_idx = Some(pos + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        let Some(end) = end_idx else {
            break;
        };
        let obj = &payload_slice[..end];
        cursor = &payload_slice[end..];

        let Some(id) = extract_json_str(obj, "doc_id") else {
            continue;
        };
        let slice_str = extract_json_str(obj, "slice_id").unwrap_or_else(|| "markets".to_owned());
        let Ok(slice_id) = SliceId::parse(&slice_str) else {
            continue;
        };
        let entity_type =
            extract_json_str(obj, "entity_type").unwrap_or_else(|| "dataset".to_owned());
        let title = extract_json_str(obj, "title").unwrap_or_else(|| id.clone());
        let doc_body = extract_json_str(obj, "body").unwrap_or_default();
        let deep_link_route =
            extract_json_str(obj, "deep_link_route").unwrap_or_else(|| "/".to_owned());
        let allowed_principals = extract_json_str_array(obj, "allowed_principals");

        let mut facets = BTreeMap::new();
        facets.insert("entity_type".to_owned(), entity_type.clone());
        let dataset = DatasetId::parse(&id)
            .unwrap_or_else(|_| DatasetId::parse("portico.search").expect("valid constant dataset"));

        docs.push(SearchDocument {
            id,
            slice_id,
            entity_type,
            title,
            body: doc_body,
            keywords: Vec::new(),
            facets,
            allowed_principals,
            required_action: ActionName::parse("Action::Search").expect("valid constant action"),
            dataset,
            deep_link_route,
            drawer_supported: true,
            pin_widget_id: None,
            metadata: crate::search::SearchDocMetadata::default(),
        });
    }
    docs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn qdrant_backend_provisions_collection_upserts_scrolls_and_deletes_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock qdrant");
        let port = listener.local_addr().unwrap().port();

        let scroll_resp = r#"{"result":{"points":[{"id":1,"payload":{"doc_id":"desk_brief.briefing","slice_id":"desk_brief","entity_type":"dataset","title":"Desk Briefing","body":"Python HTMX slot","allowed_principals":["Role::data_owner","Role::data_consumer"],"deep_link_route":"/desk-brief"}}]},"status":"ok"}"#;

        let server = thread::spawn(move || {
            for idx in 0..5 {
                let (mut stream, _) = listener.accept().expect("accept qdrant client");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp_body = match idx {
                    0 => {
                        assert!(req.starts_with("GET /readyz HTTP/1.1"));
                        r#"{"status":"ok"}"#
                    }
                    1 => {
                        assert!(req.starts_with("PUT /collections/portico_portal_v1 HTTP/1.1"));
                        r#"{"status":"ok"}"#
                    }
                    2 => {
                        assert!(
                            req.starts_with("PUT /collections/portico_portal_v1/points?wait=true HTTP/1.1")
                        );
                        assert!(req.contains("\"doc_id\":\"execution_pulse.orders\""));
                        assert!(req.contains("\"allowed_principals\":[\"Role::data_owner\"]"));
                        r#"{"status":"ok"}"#
                    }
                    3 => {
                        assert!(
                            req.starts_with("POST /collections/portico_portal_v1/points/delete?wait=true HTTP/1.1")
                        );
                        r#"{"status":"ok"}"#
                    }
                    4 => {
                        assert!(
                            req.starts_with("POST /collections/portico_portal_v1/points/scroll HTTP/1.1")
                        );
                        scroll_resp
                    }
                    _ => unreachable!(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cfg = QdrantConfig::parse_url(&format!("http://127.0.0.1:{port}"))
            .unwrap()
            .with_api_key("dev-key");
        let backend = QdrantSearchBackend::new(cfg);
        backend.ping().expect("GET /readyz succeeds");
        backend.ensure_collection().expect("PUT /collections succeeds");

        let doc = SearchDocument {
            id: "execution_pulse.orders".to_owned(),
            slice_id: SliceId::parse("execution_pulse").unwrap(),
            entity_type: "dataset".to_owned(),
            title: "Execution Pulse".to_owned(),
            body: "TypeScript Node HTMX/Datastar render slot".to_owned(),
            keywords: vec!["typescript".to_owned()],
            facets: BTreeMap::from([("entity_type".to_owned(), "dataset".to_owned())]),
            allowed_principals: vec!["Role::data_owner".to_owned()],
            required_action: ActionName::parse("Action::Search").unwrap(),
            dataset: DatasetId::parse("execution_pulse.orders").unwrap(),
            deep_link_route: "/execution-pulse".to_owned(),
            drawer_supported: true,
            pin_widget_id: Some("execution-pulse-slot".to_owned()),
            metadata: crate::search::SearchDocMetadata::default(),
        };
        backend.upsert(doc);
        assert_eq!(backend.all_documents().len(), 1);
        assert!(backend.delete("execution_pulse.orders"));
        assert!(backend.all_documents().is_empty());

        // Cold-start hydration from Qdrant scroll restores persisted points
        let hydrated = backend.hydrate_from_remote().expect("scroll hydrate succeeds");
        assert_eq!(hydrated, 1);
        let docs = backend.all_documents();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].id, "desk_brief.briefing");
        assert_eq!(docs[0].deep_link_route, "/desk-brief");
        assert_eq!(docs[0].allowed_principals.len(), 2);

        let _ = server.join();
    }
}
