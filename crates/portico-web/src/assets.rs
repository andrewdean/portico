use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use tower_http::services::ServeDir;

const JS_CONTENT_TYPE: &str = "text/javascript; charset=utf-8";
const CSS_CONTENT_TYPE: &str = "text/css; charset=utf-8";
const NO_CACHE_HEADER: &str = "no-store, no-cache, must-revalidate";
const IMMUTABLE_CACHE_HEADER: &str = "public, max-age=31536000, immutable";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticCachePolicy {
    Immutable,
    NoStore,
}

impl StaticCachePolicy {
    fn from_request(uri: &axum::http::Uri, ext: Option<&str>, dev_override: bool) -> Self {
        if dev_override {
            return Self::NoStore;
        }
        let has_version_query = uri.query().is_some_and(|q| {
            q.split('&').any(|pair| {
                pair.split_once('=')
                    .is_some_and(|(k, v)| k == "v" && !v.is_empty())
            })
        });
        let is_content_hashed_font = matches!(ext, Some("woff2" | "woff"));
        if has_version_query || is_content_hashed_font {
            Self::Immutable
        } else {
            Self::NoStore
        }
    }

    const fn header_value(self) -> HeaderValue {
        match self {
            Self::Immutable => HeaderValue::from_static(IMMUTABLE_CACHE_HEADER),
            Self::NoStore => HeaderValue::from_static(NO_CACHE_HEADER),
        }
    }
}

fn collect_static_files_sorted(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    children.sort();
    for path in children {
        if path.is_dir() {
            collect_static_files_sorted(root, &path, out);
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_path_buf());
        }
    }
}

/// Computes a deterministic content-based asset version identical across all replicas
/// running the same build and static bundle. Falls back to the current Unix timestamp
/// when `PORTICO_FRAMEWORK_STATIC_DIR` is set for live local development.
pub fn compute_asset_version(app_static_dir: &Path, extra_inputs: &[String]) -> u64 {
    if framework_override_dir().is_some() {
        return std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_secs().max(1));
    }
    let mut manifest = Vec::with_capacity(4096);
    for asset in EMBEDDED_ASSETS {
        manifest.extend_from_slice(asset.public_path.as_bytes());
        manifest.push(0);
        manifest.extend_from_slice(&portal_sha256(asset.contents.as_bytes()));
    }
    for input in extra_inputs {
        manifest.extend_from_slice(input.as_bytes());
        manifest.push(0);
    }
    let mut rel_files = Vec::new();
    collect_static_files_sorted(app_static_dir, app_static_dir, &mut rel_files);
    rel_files.sort();
    for rel in rel_files {
        let full = app_static_dir.join(&rel);
        if let Ok(bytes) = std::fs::read(&full) {
            manifest.extend_from_slice(rel.to_string_lossy().as_bytes());
            manifest.push(0);
            manifest.extend_from_slice(&portal_sha256(&bytes));
        }
    }
    let digest = portal_sha256(&manifest);
    // Keep within JS safe integer / readable decimal range (48 bits) and non-zero.
    let raw = u64::from_be_bytes([
        0, 0, digest[0], digest[1], digest[2], digest[3], digest[4], digest[5],
    ]);
    raw.max(1)
}

#[derive(Debug, Clone, Copy)]
struct EmbeddedAsset {
    /// Route path relative to `/static` (e.g., `/shared/roc-runtime.js`).
    sub_path: &'static str,
    /// Full public URL path (e.g., `/static/shared/roc-runtime.js`).
    public_path: &'static str,
    /// Relative path inside `runtime/` (used for `PORTICO_FRAMEWORK_STATIC_DIR` live dev overrides).
    runtime_rel_path: &'static str,
    content_type: &'static str,
    is_js: bool,
    contents: &'static str,
}

const EMBEDDED_ASSETS: [EmbeddedAsset; 27] = [
    EmbeddedAsset {
        sub_path: "/shared/roc-runtime.js",
        public_path: "/static/shared/roc-runtime.js",
        runtime_rel_path: "roc-runtime.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/roc-runtime.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/roc-web-component.js",
        public_path: "/static/shared/roc-web-component.js",
        runtime_rel_path: "roc-web-component.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/roc-web-component.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-arrow-bus.js",
        public_path: "/static/shared/portico-arrow-bus.js",
        runtime_rel_path: "portico-arrow-bus.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-arrow-bus.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-render-slot.js",
        public_path: "/static/shared/portico-render-slot.js",
        runtime_rel_path: "portico-render-slot.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-render-slot.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-hypermedia.js",
        public_path: "/static/shared/portico-hypermedia.js",
        runtime_rel_path: "portico-hypermedia.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-hypermedia.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-slot-resilience.js",
        public_path: "/static/shared/portico-slot-resilience.js",
        runtime_rel_path: "portico-slot-resilience.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-slot-resilience.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-bus-replay.js",
        public_path: "/static/shared/portico-bus-replay.js",
        runtime_rel_path: "portico-bus-replay.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-bus-replay.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-telemetry.js",
        public_path: "/static/shared/portico-telemetry.js",
        runtime_rel_path: "portico-telemetry.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-telemetry.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-offline-queue.js",
        public_path: "/static/shared/portico-offline-queue.js",
        runtime_rel_path: "portico-offline-queue.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-offline-queue.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-split-pane.js",
        public_path: "/static/shared/portico-split-pane.js",
        runtime_rel_path: "portico-split-pane.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-split-pane.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-i18n.js",
        public_path: "/static/shared/portico-i18n.js",
        runtime_rel_path: "portico-i18n.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/portico-i18n.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-portal-shell.js",
        public_path: "/static/shared/portico-portal-shell.js",
        runtime_rel_path: "shell/portico-portal-shell.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-portal-shell.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-core.js",
        public_path: "/static/shared/portico-shell-core.js",
        runtime_rel_path: "shell/portico-shell-core.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-core.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-sse.js",
        public_path: "/static/shared/portico-shell-sse.js",
        runtime_rel_path: "shell/portico-shell-sse.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-sse.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-prefs.js",
        public_path: "/static/shared/portico-shell-prefs.js",
        runtime_rel_path: "shell/portico-shell-prefs.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-prefs.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-workspace.js",
        public_path: "/static/shared/portico-shell-workspace.js",
        runtime_rel_path: "shell/portico-shell-workspace.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-workspace.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-governance.js",
        public_path: "/static/shared/portico-shell-governance.js",
        runtime_rel_path: "shell/portico-shell-governance.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-governance.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-drawers.js",
        public_path: "/static/shared/portico-shell-drawers.js",
        runtime_rel_path: "shell/portico-shell-drawers.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-drawers.js"),
    },
    EmbeddedAsset {
        sub_path: "/shared/portico-shell-persona.js",
        public_path: "/static/shared/portico-shell-persona.js",
        runtime_rel_path: "shell/portico-shell-persona.js",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/shell/portico-shell-persona.js"),
    },
    EmbeddedAsset {
        sub_path: "/styles/tokens.css",
        public_path: "/static/styles/tokens.css",
        runtime_rel_path: "styles/tokens.css",
        content_type: CSS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/styles/tokens.css"),
    },
    EmbeddedAsset {
        sub_path: "/styles/portal.css",
        public_path: "/static/styles/portal.css",
        runtime_rel_path: "styles/portal.css",
        content_type: CSS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/styles/portal.css"),
    },
    EmbeddedAsset {
        sub_path: "/shared/apache-arrow.mjs",
        public_path: "/static/shared/apache-arrow.mjs",
        runtime_rel_path: "vendor/apache-arrow/apache-arrow.mjs",
        content_type: JS_CONTENT_TYPE,
        is_js: true,
        contents: include_str!("../../../runtime/vendor/apache-arrow/apache-arrow.mjs"),
    },
    EmbeddedAsset {
        sub_path: "/shared/fb/builder.mjs",
        public_path: "/static/shared/fb/builder.mjs",
        runtime_rel_path: "vendor/apache-arrow/fb/builder.mjs",
        content_type: JS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/vendor/apache-arrow/fb/builder.mjs"),
    },
    EmbeddedAsset {
        sub_path: "/shared/fb/byte-buffer.mjs",
        public_path: "/static/shared/fb/byte-buffer.mjs",
        runtime_rel_path: "vendor/apache-arrow/fb/byte-buffer.mjs",
        content_type: JS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/vendor/apache-arrow/fb/byte-buffer.mjs"),
    },
    EmbeddedAsset {
        sub_path: "/shared/fb/constants.mjs",
        public_path: "/static/shared/fb/constants.mjs",
        runtime_rel_path: "vendor/apache-arrow/fb/constants.mjs",
        content_type: JS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/vendor/apache-arrow/fb/constants.mjs"),
    },
    EmbeddedAsset {
        sub_path: "/shared/fb/encoding.mjs",
        public_path: "/static/shared/fb/encoding.mjs",
        runtime_rel_path: "vendor/apache-arrow/fb/encoding.mjs",
        content_type: JS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/vendor/apache-arrow/fb/encoding.mjs"),
    },
    EmbeddedAsset {
        sub_path: "/shared/fb/utils.mjs",
        public_path: "/static/shared/fb/utils.mjs",
        runtime_rel_path: "vendor/apache-arrow/fb/utils.mjs",
        content_type: JS_CONTENT_TYPE,
        is_js: false,
        contents: include_str!("../../../runtime/vendor/apache-arrow/fb/utils.mjs"),
    },
];

fn framework_override_dir() -> Option<PathBuf> {
    std::env::var("PORTICO_FRAMEWORK_STATIC_DIR")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn read_asset_bytes(asset: &EmbeddedAsset) -> Vec<u8> {
    if let Some(dir) = framework_override_dir() {
        let by_runtime = dir.join(asset.runtime_rel_path);
        if let Ok(bytes) = std::fs::read(&by_runtime) {
            return bytes;
        }
        let by_sub = dir.join(asset.sub_path.trim_start_matches('/'));
        if let Ok(bytes) = std::fs::read(&by_sub) {
            return bytes;
        }
    }
    asset.contents.as_bytes().to_vec()
}

fn serve_embedded_asset(asset: EmbeddedAsset) -> Response {
    let bytes = read_asset_bytes(&asset);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, asset.content_type)
        .body(axum::body::Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn static_cache_headers(req: axum::extract::Request, next: Next) -> Response {
    let ext = Path::new(req.uri().path())
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let policy = StaticCachePolicy::from_request(
        req.uri(),
        ext.as_deref(),
        framework_override_dir().is_some(),
    );
    let mut res = next.run(req).await;
    if res.status().is_success() {
        match ext.as_deref() {
            Some("mjs") => {
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(JS_CONTENT_TYPE),
                );
            }
            Some("css") => {
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(CSS_CONTENT_TYPE),
                );
            }
            _ => {}
        }
        res.headers_mut()
            .insert(header::CACHE_CONTROL, policy.header_value());
    } else {
        res.headers_mut().insert(
            header::CACHE_CONTROL,
            StaticCachePolicy::NoStore.header_value(),
        );
    }
    res
}

/// Builds the `/static` nested router serving all embedded framework JS/CSS assets
/// (with optional `PORTICO_FRAMEWORK_STATIC_DIR` live dev override) and falling back to
/// `ServeDir(app_static_dir)` for application-specific bundles, fonts, and brand CSS.
pub fn build_static_router<S>(app_static_dir: PathBuf) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let mut router = Router::<S>::new();
    for asset in EMBEDDED_ASSETS {
        router = router.route(asset.sub_path, get(move || async move { serve_embedded_asset(asset) }));
    }
    router
        .fallback_service(ServeDir::new(app_static_dir))
        .layer(middleware::from_fn(static_cache_headers))
}

/// Subresource Integrity (SRI) digest entry returned by `GET /api/assets/sri`.
#[derive(Debug, Clone, Serialize)]
pub struct SriAssetEntry {
    pub path: String,
    pub bytes: u64,
    pub integrity: String,
}

/// Zero-dependency FIPS 180-4 SHA-256 for runtime Subresource Integrity (SRI) digests.
#[allow(clippy::many_single_char_names)]
pub fn portal_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate().take(16) {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Standard Base64 encoder (RFC 4648) for SRI digest strings.
pub fn portal_base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 0x3f) as usize])
        } else {
            '='
        });
    }
    out
}

fn collect_sri_js_files(dir: &Path, prefix: &str, out: &mut BTreeMap<String, (u64, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                collect_sri_js_files(&path, &format!("{prefix}/{name}"), out);
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("js")
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
            && let Ok(bytes) = std::fs::read(&path)
        {
            let digest = portal_sha256(&bytes);
            let integrity = format!("sha256-{}", portal_base64_std(&digest));
            out.insert(format!("{prefix}/{name}"), (bytes.len() as u64, integrity));
        }
    }
}

/// Computes SHA-256 Base64 SRI digests over both embedded framework JS assets and
/// the application's `static/shared/**/*.js`, `static/gen/**/*.js`, and `static/mfe/**/*.js`
/// bundles, deduplicated by path and sorted deterministically.
pub fn compute_sri_assets(app_static_dir: &Path) -> Vec<SriAssetEntry> {
    let mut by_path: BTreeMap<String, (u64, String)> = BTreeMap::new();
    collect_sri_js_files(&app_static_dir.join("shared"), "/static/shared", &mut by_path);
    collect_sri_js_files(&app_static_dir.join("gen"), "/static/gen", &mut by_path);
    collect_sri_js_files(&app_static_dir.join("mfe"), "/static/mfe", &mut by_path);

    for asset in EMBEDDED_ASSETS.iter().filter(|a| a.is_js) {
        let bytes = read_asset_bytes(asset);
        let digest = portal_sha256(&bytes);
        let integrity = format!("sha256-{}", portal_base64_std(&digest));
        by_path.insert(
            asset.public_path.to_owned(),
            (bytes.len() as u64, integrity),
        );
    }

    by_path
        .into_iter()
        .map(|(path, (bytes, integrity))| SriAssetEntry {
            path,
            bytes,
            integrity,
        })
        .collect()
}
