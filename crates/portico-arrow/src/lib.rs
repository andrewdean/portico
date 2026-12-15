//! `portico-arrow`: Reusable Apache Arrow IPC `WebSocket` framing and BFF HMAC-SHA-256 Axum
//! verification helpers for remote `Portico` vertical slices.
//!
//! Provides:
//! - Binary Arrow Flight `WebSocket` framing matching `roc-axum-arrow` and `@portico/arrow-bus`
//!   ([`FRAME_SCHEMA`], [`FRAME_ADD`], [`FRAME_UPSERT`], [`FRAME_PAGE`], [`encode_frame`],
//!   [`encode_page_frame`], [`ArrowIpcWsEncoder`]).
//! - Zero-trust BFF HMAC-SHA-256 header verification for Axum request handlers
//!   ([`verify_bff_hmac_headers`], [`VerifiedBffIdentity`]) with seamless optional `X-Portico-Tenant`
//!   multi-tenant binding.

pub mod framing;
pub mod hmac;

pub use framing::{
    ArrowIpcWsEncoder, FRAME_ADD, FRAME_PAGE, FRAME_SCHEMA, FRAME_UPSERT, encode_frame,
    encode_page_frame,
};
pub use hmac::{VerifiedBffIdentity, verify_bff_hmac_headers};
