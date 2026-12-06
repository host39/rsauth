//! Framing of associated data and MAC input: each part (the label first) as a 4-byte big-endian
//! length and its bytes, so no two lists of fields encode alike.

/// Frames `label` and `fields`.
pub fn frame(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let size = 4 + label.len() + fields.iter().map(|field| 4 + field.len()).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    for part in std::iter::once(label.as_bytes()).chain(fields.iter().copied()) {
        let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// An optional field: empty when absent, `0x01` and the bytes when present.
pub fn optional(value: Option<&[u8]>) -> Vec<u8> {
    match value {
        None => Vec::new(),
        Some(bytes) => {
            let mut out = Vec::with_capacity(bytes.len() + 1);
            out.push(1);
            out.extend_from_slice(bytes);
            out
        }
    }
}
