//! A small CBOR reader (RFC 8949) for what WebAuthn sends: attestation objects, attestation
//! statements, and COSE keys. Definite lengths only, no tags, no floats, bounded depth and
//! size, duplicate map keys refused. Anything else is malformed: authenticators encode these
//! structures in CTAP2 canonical CBOR, which never needs more.

/// Nesting deeper than this is refused.
const MAX_DEPTH: usize = 8;
/// More items than this in one array or map is refused.
const MAX_ITEMS: u64 = 256;

/// A decoded CBOR item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Value {
    /// An unsigned or negative integer.
    Integer(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    /// The value under an integer or text `key` of a map.
    pub(crate) fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(entry, _)| entry == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value under the integer `key` of a map.
    pub(crate) fn int_key(&self, key: i128) -> Option<&Value> {
        self.get(&Value::Integer(key))
    }

    /// The value under the text `key` of a map.
    pub(crate) fn text_key(&self, key: &str) -> Option<&Value> {
        self.get(&Value::Text(key.to_owned()))
    }

    pub(crate) fn as_integer(&self) -> Option<i128> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// The input is not CBOR this reader accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Malformed;

/// Decodes exactly one item that fills `bytes`.
pub(crate) fn decode(bytes: &[u8]) -> Result<Value, Malformed> {
    let (value, used) = decode_prefix(bytes)?;
    if used == bytes.len() {
        Ok(value)
    } else {
        Err(Malformed)
    }
}

/// Decodes the item at the start of `bytes`; returns it and how many bytes it took.
pub(crate) fn decode_prefix(bytes: &[u8]) -> Result<(Value, usize), Malformed> {
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.item(0)?;
    Ok((value, reader.at))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], Malformed> {
        let end = self.at.checked_add(count).ok_or(Malformed)?;
        let slice = self.bytes.get(self.at..end).ok_or(Malformed)?;
        self.at = end;
        Ok(slice)
    }

    /// The argument of a head with additional information `info`.
    fn argument(&mut self, info: u8) -> Result<u64, Malformed> {
        let width = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            // Reserved values and indefinite lengths.
            _ => return Err(Malformed),
        };
        let bytes = self.take(width)?;
        Ok(bytes
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)))
    }

    fn length(&mut self, info: u8) -> Result<usize, Malformed> {
        usize::try_from(self.argument(info)?).map_err(|_| Malformed)
    }

    fn item(&mut self, depth: usize) -> Result<Value, Malformed> {
        if depth > MAX_DEPTH {
            return Err(Malformed);
        }
        let head = *self.take(1)?.first().ok_or(Malformed)?;
        let (major, info) = (head >> 5, head & 0x1f);
        match major {
            0 => Ok(Value::Integer(i128::from(self.argument(info)?))),
            1 => Ok(Value::Integer(-1 - i128::from(self.argument(info)?))),
            2 => {
                let length = self.length(info)?;
                Ok(Value::Bytes(self.take(length)?.to_vec()))
            }
            3 => {
                let length = self.length(info)?;
                let text = std::str::from_utf8(self.take(length)?).map_err(|_| Malformed)?;
                Ok(Value::Text(text.to_owned()))
            }
            4 => {
                let count = self.argument(info)?;
                if count > MAX_ITEMS {
                    return Err(Malformed);
                }
                let items = (0..count)
                    .map(|_| self.item(depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Value::Array(items))
            }
            5 => {
                let count = self.argument(info)?;
                if count > MAX_ITEMS {
                    return Err(Malformed);
                }
                let mut entries: Vec<(Value, Value)> = Vec::new();
                for _ in 0..count {
                    let key = self.item(depth + 1)?;
                    if !matches!(key, Value::Integer(_) | Value::Text(_))
                        || entries.iter().any(|(seen, _)| *seen == key)
                    {
                        return Err(Malformed);
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(Malformed),
            },
            // Tags (6).
            _ => Err(Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_items_webauthn_uses() {
        // {"fmt": "none", 1: -7, 2: h'0102', 3: [true, null]}
        let bytes = [
            0xa4, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x01, 0x26, 0x02, 0x42,
            0x01, 0x02, 0x03, 0x82, 0xf5, 0xf6,
        ];
        let value = decode(&bytes).expect("valid");
        assert_eq!(value.text_key("fmt").and_then(Value::as_text), Some("none"));
        assert_eq!(value.int_key(1).and_then(Value::as_integer), Some(-7));
        assert_eq!(
            value.int_key(2).and_then(Value::as_bytes),
            Some([1u8, 2].as_slice())
        );
        assert_eq!(
            value.int_key(3),
            Some(&Value::Array(vec![Value::Bool(true), Value::Null]))
        );
        // A 2-byte argument, and a negative 1-byte one.
        assert_eq!(decode(&[0x19, 0x01, 0x00]), Ok(Value::Integer(256)));
        assert_eq!(decode(&[0x38, 0xff]), Ok(Value::Integer(-256)));
        assert_eq!(decode(&[0x39, 0x01, 0x00]), Ok(Value::Integer(-257)));
    }

    #[test]
    fn refuses_what_webauthn_never_sends() {
        for bytes in [
            &[0x5f, 0x41, 0x00, 0xff][..],   // indefinite byte string
            &[0xc1, 0x00],                   // tag
            &[0xf9, 0x00, 0x00],             // half float
            &[0x42, 0x01],                   // truncated
            &[0x01, 0x02],                   // trailing bytes
            &[0xa2, 0x01, 0x01, 0x01, 0x02], // duplicate key
            &[0xa1, 0x41, 0x00, 0x01],       // byte string key
            &[0x1c],                         // reserved
        ] {
            assert_eq!(decode(bytes), Err(Malformed), "{bytes:02x?}");
        }
        let deep: Vec<u8> = std::iter::repeat_n(0x81, 20).chain([0x00]).collect();
        assert_eq!(decode(&deep), Err(Malformed));
        let (value, used) = decode_prefix(&[0x01, 0xff]).expect("prefix");
        assert_eq!((value, used), (Value::Integer(1), 1));
    }
}
