//! Binary Apache Arrow IPC `WebSocket` framing matching `roc-axum-arrow` and `@portico/arrow-bus`.
//!
//! Frame layout:
//! - `[FRAME_SCHEMA (0x00) | Arrow IPC Schema bytes]`
//! - `[FRAME_ADD (0x01) | Arrow IPC RecordBatch bytes]`
//! - `[FRAME_UPSERT (0x02) | Arrow IPC RecordBatch bytes]`
//! - `[FRAME_PAGE (0x04) | little-endian u32 reqId | Arrow IPC RecordBatch bytes]`

use std::fmt;

use arrow_array::RecordBatch;
use arrow_ipc::writer::StreamWriter;
use arrow_schema::Schema;

/// Binary frame tag carrying an Apache Arrow IPC `Schema` message.
pub const FRAME_SCHEMA: u8 = 0x00;
/// Binary frame tag carrying an additive Apache Arrow IPC `RecordBatch` message.
pub const FRAME_ADD: u8 = 0x01;
/// Binary frame tag carrying an upsert Apache Arrow IPC `RecordBatch` message.
pub const FRAME_UPSERT: u8 = 0x02;
/// Binary frame tag carrying a paginated Apache Arrow IPC `RecordBatch` message prefixed by a
/// little-endian `u32` `reqId`.
pub const FRAME_PAGE: u8 = 0x04;

/// Prepends a 1-byte protocol tag (`FRAME_SCHEMA`, `FRAME_ADD`, `FRAME_UPSERT`, etc.) to `payload`.
#[must_use]
pub fn encode_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(tag);
    out.extend_from_slice(payload);
    out
}

/// Encodes a `0x04 Page` binary frame matching `roc-axum-arrow` and `@portico/arrow-bus`:
/// `[FRAME_PAGE | req_id.to_le_bytes() | payload]`.
#[must_use]
pub fn encode_page_frame(req_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(FRAME_PAGE);
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Stateful Apache Arrow IPC streaming encoder backed by `StreamWriter<Vec<u8>>`.
///
/// Produces an initial `Schema` IPC message on construction followed by per-batch `RecordBatch`
/// IPC messages suitable for binary `WebSocket` delivery.
pub struct ArrowIpcWsEncoder {
    writer: StreamWriter<Vec<u8>>,
}

impl fmt::Debug for ArrowIpcWsEncoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArrowIpcWsEncoder").finish_non_exhaustive()
    }
}

impl ArrowIpcWsEncoder {
    /// Initializes an Arrow IPC `StreamWriter` for `schema` and returns `(encoder, schema_ipc_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns an error message if `StreamWriter::try_new` rejects `schema` or fails to serialize
    /// the initial Arrow IPC `Schema` header.
    pub fn try_new(schema: &Schema) -> Result<(Self, Vec<u8>), String> {
        let mut writer = StreamWriter::try_new(Vec::new(), schema).map_err(|e| e.to_string())?;
        let schema_bytes = std::mem::take(writer.get_mut());
        Ok((Self { writer }, schema_bytes))
    }

    /// Encodes a `RecordBatch` into binary Arrow IPC message bytes (prefixed with `0xFFFFFFFF`).
    ///
    /// # Errors
    ///
    /// Returns an error message if `batch` does not match the encoder's schema or cannot be
    /// serialized into Arrow IPC bytes.
    pub fn encode_batch(&mut self, batch: &RecordBatch) -> Result<Vec<u8>, String> {
        self.writer.write(batch).map_err(|e| e.to_string())?;
        Ok(std::mem::take(self.writer.get_mut()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::Arc;

    use arrow_array::{Array, Float64Array, Int64Array, RecordBatch, StringArray};
    use arrow_ipc::reader::StreamReader;
    use arrow_schema::{DataType, Field, Schema};

    use super::{
        ArrowIpcWsEncoder, FRAME_ADD, FRAME_PAGE, FRAME_SCHEMA, FRAME_UPSERT, encode_frame,
        encode_page_frame,
    };

    const IPC_CONTINUATION: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

    fn sample_schema() -> Arc<Schema> {
        let fields = vec![
            Field::new("trade_id", DataType::Utf8, false),
            Field::new("qty", DataType::Int64, false),
            Field::new("price", DataType::Float64, false),
        ];
        let metadata = HashMap::from([
            ("portico.dataset".to_owned(), "acme.orders".to_owned()),
            ("portico.protocol".to_owned(), "apache-arrow-ipc-v1".to_owned()),
        ]);
        Arc::new(Schema::new_with_metadata(fields, metadata))
    }

    fn sample_batch(schema: &Arc<Schema>) -> RecordBatch {
        RecordBatch::try_new(
            Arc::clone(schema),
            vec![
                Arc::new(StringArray::from(vec!["TRD-1", "TRD-2", "TRD-3"])),
                Arc::new(Int64Array::from(vec![100, 250, 400])),
                Arc::new(Float64Array::from(vec![101.25, 101.50, 101.75])),
            ],
        )
        .expect("valid sample RecordBatch")
    }

    #[test]
    fn encode_frame_prepends_tag_byte() {
        assert_eq!(encode_frame(FRAME_SCHEMA, b"abc"), vec![0x00, b'a', b'b', b'c']);
        assert_eq!(encode_frame(FRAME_ADD, b""), vec![0x01]);
        assert_eq!(encode_frame(FRAME_UPSERT, &[0xde, 0xad]), vec![0x02, 0xde, 0xad]);
    }

    #[test]
    fn encode_page_frame_uses_little_endian_req_id() {
        let req_id: u32 = 0x0102_0304;
        let payload = b"arrow-batch";
        let frame = encode_page_frame(req_id, payload);

        assert_eq!(frame.len(), 5 + payload.len());
        assert_eq!(frame[0], FRAME_PAGE);
        assert_eq!(&frame[1..5], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]), req_id);
        assert_eq!(&frame[5..], payload);
    }

    #[test]
    fn arrow_ipc_ws_encoder_round_trips_schema_and_batches_through_frames() {
        let schema = sample_schema();
        let (mut encoder, schema_bytes) =
            ArrowIpcWsEncoder::try_new(&schema).expect("schema IPC encoding succeeds");
        assert_eq!(&schema_bytes[..4], &IPC_CONTINUATION);

        let batch = sample_batch(&schema);
        let batch_bytes = encoder
            .encode_batch(&batch)
            .expect("batch IPC encoding succeeds");
        assert_eq!(&batch_bytes[..4], &IPC_CONTINUATION);

        let schema_frame = encode_frame(FRAME_SCHEMA, &schema_bytes);
        assert_eq!(schema_frame[0], FRAME_SCHEMA);

        let add_frame = encode_frame(FRAME_ADD, &batch_bytes);
        assert_eq!(add_frame[0], FRAME_ADD);

        let page_frame = encode_page_frame(42, &batch_bytes);
        assert_eq!(page_frame[0], FRAME_PAGE);
        assert_eq!(&page_frame[1..5], &42_u32.to_le_bytes());

        // Reconstruct a single Arrow IPC stream from stripped wire frames just like `@portico/arrow-bus`.
        let mut combined =
            Vec::with_capacity(schema_frame[1..].len() + add_frame[1..].len() + page_frame[5..].len());
        combined.extend_from_slice(&schema_frame[1..]);
        combined.extend_from_slice(&add_frame[1..]);
        combined.extend_from_slice(&page_frame[5..]);

        let reader =
            StreamReader::try_new(Cursor::new(combined), None).expect("valid Arrow IPC stream");
        let decoded_schema = reader.schema();
        let field_names: Vec<&str> = decoded_schema
            .fields()
            .iter()
            .map(|f| f.name().as_str())
            .collect();
        assert_eq!(field_names, vec!["trade_id", "qty", "price"]);
        assert_eq!(
            decoded_schema.metadata().get("portico.dataset").map(String::as_str),
            Some("acme.orders")
        );

        let decoded_batches: Vec<RecordBatch> = reader
            .collect::<Result<Vec<_>, _>>()
            .expect("all batches decode");
        assert_eq!(decoded_batches.len(), 2);

        for decoded in &decoded_batches {
            assert_eq!(decoded.num_rows(), 3);
            let ids = decoded
                .column(0)
                .as_any()
                .downcast_ref::<StringArray>()
                .expect("Utf8 column");
            assert_eq!(ids.len(), 3);
            assert_eq!(ids.value(0), "TRD-1");
            assert_eq!(ids.value(2), "TRD-3");

            let qtys = decoded
                .column(1)
                .as_any()
                .downcast_ref::<Int64Array>()
                .expect("Int64 column");
            assert_eq!(qtys.values(), &[100, 250, 400]);
        }
    }
}
