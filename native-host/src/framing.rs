use std::io::{ErrorKind, Read, Write};

use serde::{de::DeserializeOwned, Serialize};
use zeroize::Zeroizing;

use crate::error::{NativeHostError, Result};

/// Hard maximum Native Messaging / IPC payload size (1 MB).
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Reads a single 32-bit native-endian length-prefixed frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF before the 4-byte length prefix.
/// Rejects zero-length frames and payloads exceeding `MAX_MESSAGE_BYTES`.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(NativeHostError::Io(err)),
    }

    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 {
        return Err(NativeHostError::InvalidFrame(
            "zero-length frame is not allowed".to_string(),
        ));
    }
    if len > MAX_MESSAGE_BYTES {
        return Err(NativeHostError::PayloadTooLarge(len));
    }

    let mut payload = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(payload.as_mut())?;
    Ok(Some(payload))
}

/// Writes a single 32-bit native-endian length-prefixed frame to `writer` and flushes.
///
/// Rejects empty payloads or payloads exceeding `MAX_MESSAGE_BYTES` before writing.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return Err(NativeHostError::InvalidFrame(
            "cannot write zero-length frame".to_string(),
        ));
    }
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(NativeHostError::PayloadTooLarge(payload.len()));
    }

    let len = u32::try_from(payload.len())
        .map_err(|_| NativeHostError::PayloadTooLarge(payload.len()))?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads and deserializes a framed UTF-8 JSON message.
pub fn read_json_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>> {
    let Some(bytes) = read_frame(reader)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_slice(&bytes)?;
    Ok(Some(parsed))
}

/// Serializes `msg` to JSON into a zeroizing buffer and writes it as a length-prefixed frame.
pub fn write_json_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let json = Zeroizing::new(serde_json::to_vec(msg)?);
    write_frame(writer, &json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn round_trips_valid_frame() {
        let mut buf = Vec::new();
        let msg = serde_json::json!({"ping": true, "count": 42});
        write_json_frame(&mut buf, &msg).unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded: serde_json::Value = read_json_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_frame(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_read_and_write() {
        let oversized = vec![b'a'; MAX_MESSAGE_BYTES + 1];
        let mut out = Vec::new();
        assert!(matches!(
            write_frame(&mut out, &oversized),
            Err(NativeHostError::PayloadTooLarge(_))
        ));

        let bad_len = ((MAX_MESSAGE_BYTES + 1) as u32).to_ne_bytes();
        let mut cursor = Cursor::new(bad_len.to_vec());
        assert!(matches!(
            read_frame(&mut cursor),
            Err(NativeHostError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn rejects_zero_length_and_truncated_payloads() {
        let zero_len = 0u32.to_ne_bytes();
        let mut cursor = Cursor::new(zero_len.to_vec());
        assert!(matches!(
            read_frame(&mut cursor),
            Err(NativeHostError::InvalidFrame(_))
        ));

        let mut truncated = 10u32.to_ne_bytes().to_vec();
        truncated.extend_from_slice(b"abc");
        let mut cursor2 = Cursor::new(truncated);
        assert!(matches!(read_frame(&mut cursor2), Err(NativeHostError::Io(_))));
    }
}
