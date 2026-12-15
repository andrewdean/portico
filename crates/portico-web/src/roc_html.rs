//! Server-Side HTML & Hypermedia Fragment Helpers for Roc `Html` DSL (`roc-forge --emit=rs`).
//!
//! Provides:
//! - Safe HTML escaping and void-element serialization (`VNode`, `Attr`, `to_html`)
//! - Typed Axum responses for HTMX/Datastar-style morphing HTML fragments (`FragmentHtml`)
//! - Datastar-compatible SSE element patch formatting (`format_sse_patch_elements`)

use std::fmt::Write as _;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// HTML5 void elements that must not emit closing tags.
const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Boolean HTML attributes where `"true"` / empty value renders as a bare attribute and `"false"` is omitted.
const BOOLEAN_ATTRS: &[&str] = &[
    "disabled", "hidden", "checked", "selected", "readonly", "required", "multiple", "open",
    "autofocus", "novalidate",
];

/// Escapes untrusted text for safe insertion into HTML element bodies and quoted attribute values.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Typed HTML attribute matching Roc's `Attr.Attribute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attr {
    Attr(String, String),
    Style(String, String),
    None,
}

/// Typed HTML virtual node matching Roc's `Html.VNode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VNode {
    Text(String),
    Element {
        tag: String,
        key: String,
        attrs: Vec<Attr>,
        children: Vec<Self>,
    },
    Fragment(Vec<Self>),
}

impl VNode {
    /// Serializes this node tree into a safe, XSS-escaped HTML5 string.
    #[must_use]
    pub fn to_html(&self) -> String {
        let mut out = String::new();
        self.write_html(&mut out);
        out
    }

    fn write_html(&self, out: &mut String) {
        match self {
            Self::Text(s) => out.push_str(&escape_html(s)),
            Self::Fragment(nodes) => {
                for node in nodes {
                    node.write_html(out);
                }
            }
            Self::Element {
                tag,
                key,
                attrs,
                children,
            } => {
                let _ = write!(out, "<{tag}");
                let mut classes: Vec<&str> = Vec::new();
                let mut styles: Vec<(&str, &str)> = Vec::new();
                let mut has_explicit_key = false;

                for attr in attrs {
                    match attr {
                        Attr::None => {}
                        Attr::Style(name, value) => {
                            styles.push((name.as_str(), value.as_str()));
                        }
                        Attr::Attr(name, value) => {
                            if name == "class" {
                                if !value.trim().is_empty() {
                                    classes.push(value.as_str());
                                }
                                continue;
                            }
                            if name == "data-pt-key" {
                                has_explicit_key = true;
                            }
                            if BOOLEAN_ATTRS.contains(&name.as_str()) {
                                if value == "true" || value == name.as_str() || value.is_empty() {
                                    let _ = write!(out, " {name}");
                                }
                                continue;
                            }
                            let _ = write!(out, " {name}=\"{}\"", escape_html(value));
                        }
                    }
                }

                if !key.is_empty() && !has_explicit_key {
                    let _ = write!(out, " data-pt-key=\"{}\"", escape_html(key));
                }
                if !classes.is_empty() {
                    let merged = classes.join(" ");
                    let _ = write!(out, " class=\"{}\"", escape_html(&merged));
                }
                if !styles.is_empty() {
                    out.push_str(" style=\"");
                    for (name, value) in styles {
                        let _ = write!(out, "{}:{};", escape_html(name), escape_html(value));
                    }
                    out.push('"');
                }

                out.push('>');
                if VOID_TAGS.contains(&tag.as_str()) {
                    return;
                }
                for child in children {
                    child.write_html(out);
                }
                let _ = write!(out, "</{tag}>");
            }
        }
    }
}

/// Axum HTTP response wrapper for server-rendered Roc HTML fragments (`text/html; charset=utf-8`)
/// with optional `X-Portico-Swap` / `X-Portico-Target` / `X-Portico-Push-Url` hypermedia response headers.
#[derive(Debug, Clone)]
pub struct FragmentHtml {
    pub html: String,
    pub swap: Option<String>,
    pub target: Option<String>,
    pub push_url: Option<String>,
}

impl FragmentHtml {
    /// Creates a standard HTML fragment response.
    #[must_use]
    pub fn new(html: impl Into<String>) -> Self {
        Self {
            html: html.into(),
            swap: None,
            target: None,
            push_url: None,
        }
    }

    /// Sets the `X-Portico-Swap` header (`morph`, `innerHTML`, `outerHTML`, `beforeend`).
    #[must_use]
    pub fn with_swap(mut self, swap: impl Into<String>) -> Self {
        self.swap = Some(swap.into());
        self
    }

    /// Sets the `X-Portico-Target` selector header.
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    /// Sets the `X-Portico-Push-Url` header so the browser URL stays in sync with filter state.
    #[must_use]
    pub fn with_push_url(mut self, url: impl Into<String>) -> Self {
        self.push_url = Some(url.into());
        self
    }
}

impl IntoResponse for FragmentHtml {
    fn into_response(self) -> Response {
        let mut resp = (StatusCode::OK, self.html).into_response();
        let headers = resp.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        headers.insert(
            header::HeaderName::from_static("x-portico-fragment"),
            HeaderValue::from_static("roc-html"),
        );
        if let Some(swap) = self.swap
            && let Ok(val) = HeaderValue::from_str(&swap)
        {
            headers.insert(header::HeaderName::from_static("x-portico-swap"), val);
        }
        if let Some(target) = self.target
            && let Ok(val) = HeaderValue::from_str(&target)
        {
            headers.insert(header::HeaderName::from_static("x-portico-target"), val);
        }
        if let Some(url) = self.push_url
            && let Ok(val) = HeaderValue::from_str(&url)
        {
            headers.insert(header::HeaderName::from_static("x-portico-push-url"), val);
        }
        resp
    }
}

/// Formats the multi-line `data:` body of a Datastar `datastar-patch-elements` SSE event
/// (suitable for passing directly to `axum::response::sse::Event::default().event("datastar-patch-elements").data(...)`).
#[must_use]
pub fn format_sse_patch_elements_data(selector: &str, mode: &str, html: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    if !selector.is_empty() {
        lines.push(format!("selector {selector}"));
    }
    if !mode.is_empty() {
        lines.push(format!("mode {mode}"));
    }
    for line in html.lines() {
        lines.push(format!("elements {line}"));
    }
    lines.join("\n")
}

/// Formats a complete Datastar-compatible `datastar-patch-elements` SSE frame from a rendered HTML fragment.
#[must_use]
pub fn format_sse_patch_elements(selector: &str, mode: &str, html: &str) -> String {
    let mut out = String::from("event: datastar-patch-elements\n");
    for line in format_sse_patch_elements_data(selector, mode, html).lines() {
        let _ = writeln!(out, "data: {line}");
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_escaped_html_void_tags_boolean_attrs_and_merged_styles() {
        let node = VNode::Element {
            tag: "article".into(),
            key: "card-1".into(),
            attrs: vec![
                Attr::Attr("class".into(), "portico-card".into()),
                Attr::Attr("class".into(), "portico-mp-card".into()),
                Attr::Style("gap".into(), "8px".into()),
                Attr::Attr("data-pt-get".into(), "/api/marketplace/fragments/catalog".into()),
            ],
            children: vec![
                VNode::Element {
                    tag: "input".into(),
                    key: String::new(),
                    attrs: vec![
                        Attr::Attr("type".into(), "search".into()),
                        Attr::Attr("disabled".into(), "false".into()),
                        Attr::Attr("value".into(), "a & \"b\" <c>".into()),
                    ],
                    children: vec![],
                },
                VNode::Element {
                    tag: "button".into(),
                    key: String::new(),
                    attrs: vec![Attr::Attr("disabled".into(), "true".into())],
                    children: vec![VNode::Text("<script>alert(1)</script>".into())],
                },
            ],
        };

        let html = node.to_html();
        assert!(html.contains("data-pt-key=\"card-1\""), "{html}");
        assert!(html.contains("class=\"portico-card portico-mp-card\""), "{html}");
        assert!(html.contains("style=\"gap:8px;\""), "{html}");
        assert!(html.contains("<input type=\"search\" value=\"a &amp; &quot;b&quot; &lt;c&gt;\">"), "{html}");
        assert!(!html.contains("</input>"), "void tag must not close: {html}");
        assert!(html.contains("<button disabled>&lt;script&gt;alert(1)&lt;/script&gt;</button>"), "{html}");
    }

    #[test]
    fn formats_datastar_sse_patch_elements_event() {
        let sse = format_sse_patch_elements("#mp-results", "morph", "<div id=\"mp-results\">\n  <p>ok</p>\n</div>");
        assert!(sse.starts_with("event: datastar-patch-elements\n"));
        assert!(sse.contains("data: selector #mp-results\n"));
        assert!(sse.contains("data: mode morph\n"));
        assert!(sse.contains("data: elements <div id=\"mp-results\">\n"));
        assert!(sse.ends_with("\n\n"));
    }
}
