//! Git pkt-line framing (gitprotocol-common(5)): a 4-hex-digit length that counts
//! itself, then the payload. `0000` is a flush packet, `0001` a delimiter, `0002` a
//! response end.

/// Largest pkt-line git allows: 65520 bytes including the 4-byte header.
pub const MAX_PKT_LEN: usize = 65520;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkt<'a> {
    Data(&'a [u8]),
    Flush,
    Delim,
    ResponseEnd,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PktError {
    #[error("invalid pkt-line length header")]
    BadHeader,
    #[error("pkt-line length {0} is out of range")]
    BadLength(usize),
}

/// Reads one pkt-line from the start of `buf`.
/// Returns `Ok(None)` when `buf` doesn't hold a whole packet yet, otherwise the packet
/// and the number of bytes it took.
pub fn read(buf: &[u8]) -> Result<Option<(Pkt<'_>, usize)>, PktError> {
    let Some(head) = buf.get(..4) else {
        return Ok(None);
    };
    let head = std::str::from_utf8(head).map_err(|_| PktError::BadHeader)?;
    let len = usize::from_str_radix(head, 16).map_err(|_| PktError::BadHeader)?;
    let pkt = match len {
        0 => Pkt::Flush,
        1 => Pkt::Delim,
        2 => Pkt::ResponseEnd,
        3 => return Err(PktError::BadLength(len)),
        n if n > MAX_PKT_LEN => return Err(PktError::BadLength(len)),
        n => match buf.get(4..n) {
            Some(data) => Pkt::Data(data),
            None => return Ok(None),
        },
    };
    Ok(Some((pkt, len.max(4))))
}

/// Encodes `data` as one pkt-line.
/// Panics if `data` doesn't fit; callers only encode short, bounded messages.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let len = data.len() + 4;
    assert!(len <= MAX_PKT_LEN, "pkt-line payload too large");
    let mut out = format!("{len:04x}").into_bytes();
    out.extend_from_slice(data);
    out
}

pub const FLUSH: &[u8] = b"0000";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_data_and_specials() {
        assert_eq!(read(b"0009hello").unwrap(), Some((Pkt::Data(b"hello"), 9)));
        assert_eq!(read(b"0000rest").unwrap(), Some((Pkt::Flush, 4)));
        assert_eq!(read(b"0001").unwrap(), Some((Pkt::Delim, 4)));
        assert_eq!(read(b"0002").unwrap(), Some((Pkt::ResponseEnd, 4)));
        assert_eq!(read(b"0004").unwrap(), Some((Pkt::Data(b""), 4)));
    }

    #[test]
    fn incomplete_needs_more() {
        assert_eq!(read(b"").unwrap(), None);
        assert_eq!(read(b"00").unwrap(), None);
        assert_eq!(read(b"0009hel").unwrap(), None);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(read(b"zzzz"), Err(PktError::BadHeader));
        assert_eq!(read(b"0003"), Err(PktError::BadLength(3)));
        assert_eq!(read(b"fff1"), Err(PktError::BadLength(0xfff1)));
        assert_eq!(read(b"PACK"), Err(PktError::BadHeader));
    }

    #[test]
    fn encode_round_trips() {
        let e = encode(b"unpack ok\n");
        assert_eq!(e, b"000eunpack ok\n");
        assert_eq!(
            read(&e).unwrap(),
            Some((Pkt::Data(b"unpack ok\n"), e.len()))
        );
    }
}
