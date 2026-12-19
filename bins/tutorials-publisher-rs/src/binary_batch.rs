//! Pure-Rust binary framing for `POST /content/publish/append`
//! (`Content-Type: application/x-tutorials-batch-bin`).
//!
//! Wire format (`TPB1`):
//! - 4 bytes magic: `b"TPB1"`
//! - 4 bytes little-endian `u32`: `header_len`
//! - `header_len` bytes UTF-8 JSON [`BinaryBatchHeader`]
//! - For each item in `header.entries` in order:
//!   - `entry.html_len` raw bytes (already-gzipped HTML)
//!   - `entry.source_len` raw bytes (already-gzipped source markdown, 0 if absent)
//!
//! Eliminates ~33% base64 wire bloat and giant JSON string parsing for BLOBs.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

pub const BINARY_BATCH_CONTENT_TYPE: &str = "application/x-tutorials-batch-bin";
pub const BINARY_BATCH_MAGIC: &[u8; 4] = b"TPB1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BinaryBatchError {
    #[error("binary batch payload too short")]
    Truncated,
    #[error("invalid binary batch magic (expected TPB1)")]
    InvalidMagic,
    #[error("invalid binary batch header JSON: {0}")]
    InvalidHeader(String),
    #[error("binary batch payload length mismatch (expected {expected} bytes, got {actual})")]
    LengthMismatch { expected: usize, actual: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryFileDescriptor {
    pub slug: String,
    pub html_len: usize,
    #[serde(default)]
    pub source_len: usize,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub source_repo: Option<String>,
    #[serde(default)]
    pub body_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryBatchHeader {
    pub session_id: String,
    #[serde(default)]
    pub entries: Vec<BinaryFileDescriptor>,
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub body_texts: HashMap<String, String>,
    #[serde(default)]
    pub branch_specs: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct DecodedBinaryEntry {
    pub slug: String,
    pub gzipped_html: Vec<u8>,
    pub gzipped_source: Option<Vec<u8>>,
    pub source_commit: Option<String>,
    pub source_repo: Option<String>,
    pub body_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecodedBinaryBatch {
    pub session_id: String,
    pub entries: Vec<DecodedBinaryEntry>,
    pub metadata: HashMap<String, serde_json::Value>,
    pub body_texts: HashMap<String, String>,
    pub branch_specs: HashMap<String, serde_json::Value>,
}

/// Encode a binary batch frame (used in tests and Rust clients).
pub fn encode_binary_batch(
    header: &BinaryBatchHeader,
    payloads: &[(&[u8], Option<&[u8]>)],
) -> Result<Vec<u8>, BinaryBatchError> {
    let header_bytes =
        serde_json::to_vec(header).map_err(|e| BinaryBatchError::InvalidHeader(e.to_string()))?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| BinaryBatchError::InvalidHeader("header exceeds u32::MAX".into()))?;
    let payload_total: usize = payloads
        .iter()
        .map(|(h, s)| h.len() + s.map_or(0, <[u8]>::len))
        .sum();
    let mut out = Vec::with_capacity(8 + header_bytes.len() + payload_total);
    out.extend_from_slice(BINARY_BATCH_MAGIC);
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    for (html, src) in payloads {
        out.extend_from_slice(html);
        if let Some(s) = src {
            out.extend_from_slice(s);
        }
    }
    Ok(out)
}

/// Decode a `TPB1` binary batch payload with strict bounds checks.
pub fn decode_binary_batch(bytes: &[u8]) -> Result<DecodedBinaryBatch, BinaryBatchError> {
    if bytes.len() < 8 {
        return Err(BinaryBatchError::Truncated);
    }
    if &bytes[..4] != BINARY_BATCH_MAGIC {
        return Err(BinaryBatchError::InvalidMagic);
    }
    let header_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let header_end = 8usize
        .checked_add(header_len)
        .ok_or(BinaryBatchError::Truncated)?;
    if bytes.len() < header_end {
        return Err(BinaryBatchError::Truncated);
    }
    let header: BinaryBatchHeader = serde_json::from_slice(&bytes[8..header_end])
        .map_err(|e| BinaryBatchError::InvalidHeader(e.to_string()))?;

    let mut cursor = header_end;
    let mut entries = Vec::with_capacity(header.entries.len());
    for desc in header.entries {
        let html_end = cursor
            .checked_add(desc.html_len)
            .ok_or(BinaryBatchError::Truncated)?;
        if html_end > bytes.len() {
            return Err(BinaryBatchError::LengthMismatch {
                expected: html_end,
                actual: bytes.len(),
            });
        }
        let gzipped_html = bytes[cursor..html_end].to_vec();
        cursor = html_end;

        let gzipped_source = if desc.source_len > 0 {
            let src_end = cursor
                .checked_add(desc.source_len)
                .ok_or(BinaryBatchError::Truncated)?;
            if src_end > bytes.len() {
                return Err(BinaryBatchError::LengthMismatch {
                    expected: src_end,
                    actual: bytes.len(),
                });
            }
            let src = bytes[cursor..src_end].to_vec();
            cursor = src_end;
            Some(src)
        } else {
            None
        };

        entries.push(DecodedBinaryEntry {
            slug: desc.slug,
            gzipped_html,
            gzipped_source,
            source_commit: desc.source_commit,
            source_repo: desc.source_repo,
            body_hash: desc.body_hash,
        });
    }

    if cursor != bytes.len() {
        return Err(BinaryBatchError::LengthMismatch {
            expected: cursor,
            actual: bytes.len(),
        });
    }

    Ok(DecodedBinaryBatch {
        session_id: header.session_id,
        entries,
        metadata: header.metadata,
        body_texts: header.body_texts,
        branch_specs: header.branch_specs,
    })
}
