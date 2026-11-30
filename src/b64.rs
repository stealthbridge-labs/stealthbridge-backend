//! Strict, bounded standard base64 decoding for untrusted XDR and RPC payloads.
//! Canonical padding only; non-zero trailing bits are rejected.

fn digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
pub(crate) fn decode_base64_bounded(s: &str, max_encoded_len: usize) -> Result<Vec<u8>, ()> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max_encoded_len || !b.len().is_multiple_of(4) {
        return Err(());
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, block) in b.as_chunks::<4>().0.iter().enumerate() {
        let last = i + 1 == b.len() / 4;
        let padding = usize::from(block[3] == b'=') + usize::from(block[2] == b'=');
        if (padding != 0 && !last) || padding > 2 || (block[2] == b'=' && block[3] != b'=') {
            return Err(());
        }
        let p = digit(block[0]).ok_or(())?;
        let q = digit(block[1]).ok_or(())?;
        let r = if block[2] == b'=' {
            0
        } else {
            digit(block[2]).ok_or(())?
        };
        let t = if block[3] == b'=' {
            0
        } else {
            digit(block[3]).ok_or(())?
        };
        if (padding == 1 && (r & 3) != 0) || (padding == 2 && (q & 15) != 0) {
            return Err(());
        }
        out.push((p << 2) | (q >> 4));
        if padding < 2 {
            out.push((q << 4) | (r >> 2));
        }
        if padding == 0 {
            out.push((r << 6) | t);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::decode_base64_bounded as d;

    #[test]
    fn decodes_canonical_base64_and_rejects_everything_else() {
        assert_eq!(d("aGVsbG8=", 16).unwrap(), b"hello");
        assert_eq!(d("AAEC", 16).unwrap(), [0, 1, 2]);
        for bad in [
            "",
            "aGVsbG8",
            "aGVsbG9=",
            "aG=sbG8=",
            "a===",
            "aGVs bG8=",
            "aGVs\nbG8=",
        ] {
            assert!(d(bad, 64).is_err(), "{bad}");
        }
        assert!(d("aGVsbG8=", 4).is_err(), "length bound");
    }
}
