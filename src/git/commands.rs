//! The ref-update commands at the start of a `git-receive-pack` request
//! (gitprotocol-pack(5), "Reference Update Request"):
//!
//! ```text
//! *shallow
//! PKT-LINE(old SP new SP ref NUL capabilities) *PKT-LINE(old SP new SP ref) flush
//! [push options, flush] [packfile]
//! ```
//!
//! Only the part up to the first flush is parsed; everything after it is forwarded as is.

use super::pktline::{self, Pkt, PktError};

/// An object ID in hex: 40 digits (SHA-1) or 64 (SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Oid(String);

impl Oid {
    pub fn parse(s: &str) -> Option<Self> {
        let ok = matches!(s.len(), 40 | 64)
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then(|| Self(s.to_string()))
    }

    pub fn is_zero(&self) -> bool {
        self.0.bytes().all(|b| b == b'0')
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Oid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    pub old: Oid,
    pub new: Oid,
    /// Full ref name, e.g. `refs/heads/claude/fix`.
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    Create,
    Update,
    Delete,
}

impl RefUpdate {
    pub fn kind(&self) -> UpdateKind {
        match (self.old.is_zero(), self.new.is_zero()) {
            (_, true) => UpdateKind::Delete,
            (true, false) => UpdateKind::Create,
            (false, false) => UpdateKind::Update,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commands {
    pub updates: Vec<RefUpdate>,
    /// Capabilities the client asked for on the first command line.
    pub capabilities: Vec<String>,
}

impl Commands {
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities.iter().any(|c| c == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Pkt(#[from] PktError),
    #[error("signed pushes are not supported")]
    PushCert,
    #[error("malformed ref update command")]
    BadCommand,
    #[error("invalid ref name {0:?}")]
    BadRefName(String),
    #[error("push has no ref updates")]
    Empty,
    #[error("unexpected packet before the end of the command list")]
    Unexpected,
}

/// Parses the command list from the start of `buf`.
/// Returns `Ok(None)` until `buf` holds the whole list (up to and including its flush),
/// then the commands and how many bytes they took.
pub fn parse(buf: &[u8]) -> Result<Option<(Commands, usize)>, ParseError> {
    let mut pos = 0;
    let mut out = Commands {
        updates: Vec::new(),
        capabilities: Vec::new(),
    };
    loop {
        let Some((pkt, used)) = pktline::read(&buf[pos..])? else {
            return Ok(None);
        };
        pos += used;
        let line = match pkt {
            Pkt::Flush if out.updates.is_empty() => return Err(ParseError::Empty),
            Pkt::Flush => return Ok(Some((out, pos))),
            Pkt::Data(d) => d.strip_suffix(b"\n").unwrap_or(d),
            Pkt::Delim | Pkt::ResponseEnd => return Err(ParseError::Unexpected),
        };
        if out.updates.is_empty() {
            if line.starts_with(b"shallow ") {
                continue;
            }
            if line.starts_with(b"push-cert") {
                return Err(ParseError::PushCert);
            }
        }
        let (cmd, caps) = match line.iter().position(|&b| b == 0) {
            Some(i) if out.updates.is_empty() => (&line[..i], Some(&line[i + 1..])),
            Some(_) => return Err(ParseError::BadCommand),
            None => (line, None),
        };
        out.updates.push(parse_command(cmd)?);
        if let Some(caps) = caps {
            let caps = std::str::from_utf8(caps).map_err(|_| ParseError::BadCommand)?;
            out.capabilities = caps
                .split(' ')
                .filter(|c| !c.is_empty())
                .map(String::from)
                .collect();
        }
    }
}

fn parse_command(cmd: &[u8]) -> Result<RefUpdate, ParseError> {
    let cmd = std::str::from_utf8(cmd).map_err(|_| ParseError::BadCommand)?;
    let mut parts = cmd.splitn(3, ' ');
    let (Some(old), Some(new), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ParseError::BadCommand);
    };
    let (Some(old), Some(new)) = (Oid::parse(old), Oid::parse(new)) else {
        return Err(ParseError::BadCommand);
    };
    if old.0.len() != new.0.len() || (old.is_zero() && new.is_zero()) {
        return Err(ParseError::BadCommand);
    }
    if !valid_ref_name(name) {
        return Err(ParseError::BadRefName(name.to_string()));
    }
    Ok(RefUpdate {
        old,
        new,
        name: name.to_string(),
    })
}

/// A conservative subset of git-check-ref-format(1), so rules never see a name that
/// GitHub would read differently.
fn valid_ref_name(name: &str) -> bool {
    name.starts_with("refs/")
        && name.len() <= 1024
        && !name.ends_with('/')
        && !name.ends_with(".lock")
        && !name.ends_with('.')
        && !name.contains("..")
        && !name.contains("@{")
        && !name.contains("//")
        && name
            .split('/')
            .all(|c| !c.is_empty() && !c.starts_with('.'))
        && !name
            .chars()
            .any(|c| c.is_control() || " ~^:?*[\\".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::pktline::{FLUSH, encode};

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const Z: &str = "0000000000000000000000000000000000000000";

    fn request(lines: &[String]) -> Vec<u8> {
        let mut v: Vec<u8> = lines.iter().flat_map(|l| encode(l.as_bytes())).collect();
        v.extend_from_slice(FLUSH);
        v
    }

    #[test]
    fn parses_commands_and_capabilities() {
        let mut body = request(&[
            format!("{A} {B} refs/heads/claude/x\0report-status side-band-64k agent=git/2.43\n"),
            format!("{Z} {A} refs/heads/claude/y\n"),
            format!("{B} {Z} refs/heads/claude/z"),
        ]);
        let header_len = body.len();
        body.extend_from_slice(b"PACK\0\0\0\x02");
        let (c, used) = parse(&body).unwrap().unwrap();
        assert_eq!(used, header_len);
        assert_eq!(
            c.capabilities,
            ["report-status", "side-band-64k", "agent=git/2.43"]
        );
        assert!(c.has_capability("side-band-64k"));
        let kinds: Vec<_> = c
            .updates
            .iter()
            .map(|u| (u.name.as_str(), u.kind()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("refs/heads/claude/x", UpdateKind::Update),
                ("refs/heads/claude/y", UpdateKind::Create),
                ("refs/heads/claude/z", UpdateKind::Delete),
            ]
        );
    }

    #[test]
    fn needs_whole_list() {
        let body = request(&[format!("{A} {B} refs/heads/a\0report-status")]);
        for cut in 0..body.len() {
            assert_eq!(parse(&body[..cut]).unwrap(), None, "cut at {cut}");
        }
        assert!(parse(&body).unwrap().is_some());
    }

    #[test]
    fn skips_shallow_lines() {
        let body = request(&[format!("shallow {A}"), format!("{A} {B} refs/heads/a\0")]);
        let (c, _) = parse(&body).unwrap().unwrap();
        assert_eq!(c.updates.len(), 1);
        assert!(c.capabilities.is_empty());
    }

    #[test]
    fn sha256_ids() {
        let a = "a".repeat(64);
        let body = request(&[format!("{a} {} refs/heads/a\0", "b".repeat(64))]);
        assert!(parse(&body).unwrap().is_some());
        let body = request(&[format!("{a} {B} refs/heads/a\0")]);
        assert_eq!(parse(&body), Err(ParseError::BadCommand));
    }

    #[test]
    fn rejects_bad_input() {
        let bad = |line: String| parse(&request(&[line])).unwrap_err();
        assert_eq!(bad("push-cert\0caps".to_string()), ParseError::PushCert);
        assert_eq!(bad(format!("{A} {B}")), ParseError::BadCommand);
        assert_eq!(bad(format!("{A} XYZ refs/heads/a")), ParseError::BadCommand);
        assert_eq!(bad(format!("{Z} {Z} refs/heads/a")), ParseError::BadCommand);
        assert_eq!(
            bad(format!("{A} {B} {}", "A".repeat(40))),
            ParseError::BadRefName("A".repeat(40))
        );
        for name in [
            "heads/a",
            "refs/heads/claude/../main",
            "refs/heads/a.lock",
            "refs/heads/a b",
            "refs/heads/a~1",
            "refs/heads/",
            "refs/heads//a",
            "refs/heads/.hidden",
            "refs/heads/x@{1}",
        ] {
            assert!(
                matches!(bad(format!("{A} {B} {name}")), ParseError::BadRefName(_)),
                "{name}"
            );
        }
        assert_eq!(parse(FLUSH), Err(ParseError::Empty));
        assert_eq!(parse(b"0001"), Err(ParseError::Unexpected));
        assert!(matches!(parse(b"PACK"), Err(ParseError::Pkt(_))));
    }

    #[test]
    fn nul_only_allowed_on_first_line() {
        let body = request(&[
            format!("{A} {B} refs/heads/a\0report-status"),
            format!("{A} {B} refs/heads/b\0report-status"),
        ]);
        assert_eq!(parse(&body), Err(ParseError::BadCommand));
    }
}
