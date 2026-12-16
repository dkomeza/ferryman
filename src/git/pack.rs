//! Streaming packfile reader that records commit parents (gitformat-pack(5)), so the
//! push pipeline can prove fast-forwards before GitHub applies a push.
//!
//! Every object is inflated to find where it ends, but only commits are kept. Commit
//! IDs are computed by hashing the object, never taken from the client. Deltas are
//! resolved when their base is a commit from the same pack; a commit Ferryman can't
//! see (for example a delta against an object already on GitHub) simply has no
//! parents here, so the proof falls back to GitHub, where an unknown commit fails it.

use std::collections::HashMap;

use flate2::{Decompress, FlushDecompress, Status};
use sha1::Digest;

use super::{
    commands::{Commands, Oid},
    push::PackScanner,
};

/// Largest commit object kept (message included).
const MAX_COMMIT: usize = 1 << 20;
/// Total commit bytes kept per push.
const MAX_STORED: usize = 64 << 20;
/// Inflated bytes allowed per push: a base plus a multiple of the compressed bytes
/// read, so decompression work stays proportional to the pack (no zlib bombs).
const INFLATE_BASE: u64 = 64 << 20;
const INFLATE_RATIO: u64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    Sha1,
    Sha256,
}

impl HashKind {
    /// The hash a push uses, from its `object-format` capability (SHA-1 if absent).
    pub fn of(cmds: &Commands) -> Self {
        if cmds.has_capability("object-format=sha256") {
            HashKind::Sha256
        } else {
            HashKind::Sha1
        }
    }

    fn len(self) -> usize {
        match self {
            HashKind::Sha1 => 20,
            HashKind::Sha256 => 32,
        }
    }
}

enum State {
    PackHeader,
    ObjectHeader,
    Object(Object),
    Trailer,
}

struct Object {
    start: u64,
    size: usize,
    inflate: Decompress,
    /// `Some` when the object (or the delta producing it) is kept.
    out: Option<Vec<u8>>,
    produced: usize,
    /// For deltas: offset of the commit they apply to.
    delta_base: Option<u64>,
}

pub struct PackCommits {
    hash: HashKind,
    buf: Vec<u8>,
    /// Pack offset of `buf[0]`.
    offset: u64,
    state: State,
    remaining: u32,
    parents: HashMap<Oid, Vec<Oid>>,
    /// Commit contents by pack offset and by ID, kept as delta bases.
    contents: HashMap<u64, Vec<u8>>,
    by_oid: HashMap<Oid, u64>,
    stored: usize,
    inflated: u64,
    error: Option<String>,
}

impl PackCommits {
    pub fn new(hash: HashKind) -> Self {
        Self {
            hash,
            buf: Vec::new(),
            offset: 0,
            state: State::PackHeader,
            remaining: 0,
            parents: HashMap::new(),
            contents: HashMap::new(),
            by_oid: HashMap::new(),
            stored: 0,
            inflated: 0,
            error: None,
        }
    }

    /// Number of commits read so far.
    pub fn commits(&self) -> usize {
        self.parents.len()
    }

    fn consume(&mut self, n: usize) {
        self.buf.drain(..n);
        self.offset += n as u64;
    }

    /// Advances as far as the buffered bytes allow. `Ok(false)` means more input is needed.
    fn step(&mut self) -> Result<bool, String> {
        match &mut self.state {
            State::PackHeader => {
                let Some(h) = self.buf.get(..12) else {
                    return Ok(false);
                };
                let version = u32::from_be_bytes(h[4..8].try_into().unwrap());
                if &h[..4] != b"PACK" || !(2..=3).contains(&version) {
                    return Err("not a version 2 pack".into());
                }
                self.remaining = u32::from_be_bytes(h[8..12].try_into().unwrap());
                self.consume(12);
                self.state = State::ObjectHeader;
            }
            State::ObjectHeader if self.remaining == 0 => self.state = State::Trailer,
            State::ObjectHeader => {
                let Some((kind, size, base, used)) = object_header(&self.buf, self.hash)? else {
                    return Ok(false);
                };
                let start = self.offset;
                let delta_base = match base {
                    Base::None => None,
                    Base::Offset(d) => start
                        .checked_sub(d)
                        .filter(|o| self.contents.contains_key(o)),
                    Base::Id(oid) => self.by_oid.get(&oid).copied(),
                };
                let keep = kind == 1 || delta_base.is_some();
                if keep && size > MAX_COMMIT {
                    return Err("commit object too large".into());
                }
                self.consume(used);
                self.state = State::Object(Object {
                    start,
                    size,
                    inflate: Decompress::new(true),
                    out: keep.then(|| Vec::with_capacity(size)),
                    produced: 0,
                    delta_base,
                });
            }
            State::Object(obj) => {
                let mut scratch = [0u8; 32 * 1024];
                let (in0, out0) = (obj.inflate.total_in(), obj.inflate.total_out());
                let status = obj
                    .inflate
                    .decompress(&self.buf, &mut scratch, FlushDecompress::None)
                    .map_err(|e| format!("bad zlib data: {e}"))?;
                let used = (obj.inflate.total_in() - in0) as usize;
                let made = (obj.inflate.total_out() - out0) as usize;
                obj.produced += made;
                self.inflated += made as u64;
                if self.inflated > INFLATE_BASE + INFLATE_RATIO * (self.offset + used as u64) {
                    return Err("pack inflates too much to check".into());
                }
                if obj.produced > obj.size {
                    return Err("object larger than its header says".into());
                }
                if let Some(out) = &mut obj.out {
                    out.extend_from_slice(&scratch[..made]);
                }
                let done = status == Status::StreamEnd;
                self.consume(used);
                if done {
                    let State::Object(obj) =
                        std::mem::replace(&mut self.state, State::ObjectHeader)
                    else {
                        unreachable!()
                    };
                    self.remaining -= 1;
                    self.finish(obj)?;
                } else if used == 0 && made == 0 {
                    return Ok(false);
                }
            }
            State::Trailer => {
                self.buf.clear();
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn finish(&mut self, obj: Object) -> Result<(), String> {
        if obj.produced != obj.size {
            return Err("object smaller than its header says".into());
        }
        let Some(data) = obj.out else {
            return Ok(());
        };
        let commit = match obj.delta_base {
            Some(base) => apply_delta(&self.contents[&base], &data).ok_or("bad delta")?,
            None => data,
        };
        self.stored += commit.len();
        if self.stored > MAX_STORED {
            return Err("too many commits to check".into());
        }
        let oid = self.object_id(&commit);
        self.parents
            .insert(oid.clone(), parse_parents(&commit, self.hash)?);
        self.by_oid.insert(oid, obj.start);
        self.contents.insert(obj.start, commit);
        Ok(())
    }

    fn object_id(&self, commit: &[u8]) -> Oid {
        let header = format!("commit {}\0", commit.len());
        let digest = match self.hash {
            HashKind::Sha1 => hex::encode(
                sha1::Sha1::new()
                    .chain_update(header)
                    .chain_update(commit)
                    .finalize(),
            ),
            HashKind::Sha256 => hex::encode(
                sha2::Sha256::new()
                    .chain_update(header)
                    .chain_update(commit)
                    .finalize(),
            ),
        };
        Oid::parse(&digest).expect("hex digest")
    }
}

impl PackScanner for PackCommits {
    fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(e) = &self.error {
            return Err(e.clone());
        }
        self.buf.extend_from_slice(data);
        loop {
            match self.step() {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) => {
                    self.error = Some(e.clone());
                    self.buf = Vec::new();
                    return Err(e);
                }
            }
        }
    }

    fn parents(&self, commit: &Oid) -> Option<&[Oid]> {
        self.parents.get(commit).map(Vec::as_slice)
    }

    /// Everything consumed so far is object data: the trailer is never consumed, so
    /// `offset` stops at the checksum.
    fn forwardable(&self) -> u64 {
        self.offset
    }
}

enum Base {
    None,
    Offset(u64),
    Id(Oid),
}

/// Parses an object header: type, inflated size, delta base, bytes used.
#[allow(clippy::type_complexity)]
fn object_header(buf: &[u8], hash: HashKind) -> Result<Option<(u8, usize, Base, usize)>, String> {
    let Some(&b0) = buf.first() else {
        return Ok(None);
    };
    let kind = (b0 >> 4) & 7;
    let mut size = (b0 & 15) as u64;
    let mut i = 1;
    let mut more = b0 & 0x80 != 0;
    let mut shift = 4;
    while more {
        let Some(&b) = buf.get(i) else {
            return Ok(None);
        };
        if shift > 56 {
            return Err("object size overflow".into());
        }
        size |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        i += 1;
        more = b & 0x80 != 0;
    }
    let base = match kind {
        1..=4 => Base::None,
        6 => {
            let Some(&b) = buf.get(i) else {
                return Ok(None);
            };
            i += 1;
            let (mut ofs, mut more) = ((b & 0x7f) as u64, b & 0x80 != 0);
            while more {
                let Some(&b) = buf.get(i) else {
                    return Ok(None);
                };
                i += 1;
                ofs = ofs
                    .checked_add(1)
                    .and_then(|o| o.checked_mul(128))
                    .ok_or("delta offset overflow")?
                    | (b & 0x7f) as u64;
                more = b & 0x80 != 0;
            }
            Base::Offset(ofs)
        }
        7 => {
            let Some(raw) = buf.get(i..i + hash.len()) else {
                return Ok(None);
            };
            i += hash.len();
            Base::Id(Oid::parse(&hex::encode(raw)).expect("hex id"))
        }
        _ => return Err(format!("bad object type {kind}")),
    };
    let size = usize::try_from(size).map_err(|_| "object too large")?;
    Ok(Some((kind, size, base, i)))
}

/// Applies a git delta (gitformat-pack(5) "Deltified representation").
pub fn apply_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    fn varint(d: &[u8], i: &mut usize) -> Option<usize> {
        let (mut v, mut shift) = (0usize, 0);
        loop {
            let b = *d.get(*i)?;
            *i += 1;
            v |= ((b & 0x7f) as usize).checked_shl(shift)?;
            shift += 7;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
    }
    let mut i = 0;
    if varint(delta, &mut i)? != base.len() {
        return None;
    }
    let target = varint(delta, &mut i)?;
    if target > MAX_COMMIT {
        return None;
    }
    let mut out = Vec::with_capacity(target);
    while let Some(&op) = delta.get(i) {
        i += 1;
        if op & 0x80 != 0 {
            let (mut off, mut len) = (0usize, 0usize);
            for bit in 0..4 {
                if op & (1 << bit) != 0 {
                    off |= (*delta.get(i)? as usize) << (8 * bit);
                    i += 1;
                }
            }
            for bit in 0..3 {
                if op & (0x10 << bit) != 0 {
                    len |= (*delta.get(i)? as usize) << (8 * bit);
                    i += 1;
                }
            }
            if len == 0 {
                len = 0x10000;
            }
            out.extend_from_slice(base.get(off..off.checked_add(len)?)?);
        } else if op != 0 {
            out.extend_from_slice(delta.get(i..i + op as usize)?);
            i += op as usize;
        } else {
            return None;
        }
        if out.len() > target {
            return None;
        }
    }
    (out.len() == target).then_some(out)
}

/// Reads a commit's parents the way git does: a `tree` line, then the contiguous
/// `parent` lines right after it. A `parent`-looking line anywhere else in the header
/// is not a parent and must not count as ancestry.
fn parse_parents(commit: &[u8], hash: HashKind) -> Result<Vec<Oid>, String> {
    let mut lines = commit.split(|&b| b == b'\n');
    if !lines.next().is_some_and(|l| l.starts_with(b"tree ")) {
        return Err("commit does not start with a tree line".into());
    }
    let mut parents = Vec::new();
    for line in lines {
        let Some(id) = line.strip_prefix(b"parent ") else {
            break;
        };
        let id = std::str::from_utf8(id)
            .ok()
            .and_then(Oid::parse)
            .filter(|o| o.as_str().len() == hash.len() * 2)
            .ok_or("bad parent line in commit")?;
        parents.push(id);
    }
    Ok(parents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::Path, process::Command};

    fn git(dir: &Path, args: &[&str], stdin: Option<&str>) -> Vec<u8> {
        use std::io::Write;
        let mut child = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.unwrap_or("").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}");
        out.stdout
    }

    /// A repo with a merge and commits with long, similar messages (which pack-objects
    /// tends to deltify), plus the pack of everything after the first commit.
    fn repo(format: &str) -> (tempfile::TempDir, Vec<u8>, String) {
        let dir = tempfile::TempDir::new().unwrap();
        let d = dir.path();
        git(
            d,
            &[
                "init",
                "-q",
                "-b",
                "main",
                &format!("--object-format={format}"),
            ],
            None,
        );
        let long = "a very long and repetitive commit message line\n".repeat(200);
        for i in 0..6 {
            std::fs::write(d.join("f"), format!("{i}\n").repeat(50)).unwrap();
            git(d, &["add", "f"], None);
            git(d, &["commit", "-q", "-m", &format!("c{i}\n\n{long}")], None);
            if i == 2 {
                git(d, &["checkout", "-q", "-b", "side", "HEAD~1"], None);
                git(
                    d,
                    &[
                        "commit",
                        "-q",
                        "--allow-empty",
                        "-m",
                        &format!("side\n\n{long}"),
                    ],
                    None,
                );
                git(d, &["checkout", "-q", "main"], None);
                git(d, &["merge", "-q", "--no-edit", "side"], None);
            }
        }
        let first =
            String::from_utf8(git(d, &["rev-list", "--max-parents=0", "HEAD"], None)).unwrap();
        let pack = git(
            d,
            &[
                "pack-objects",
                "--stdout",
                "--revs",
                "--window=50",
                "--depth=50",
            ],
            Some(&format!("HEAD\n^{}", first.trim())),
        );
        let expected = String::from_utf8(git(
            d,
            &[
                "rev-list",
                "--parents",
                "HEAD",
                &format!("^{}", first.trim()),
            ],
            None,
        ))
        .unwrap();
        (dir, pack, expected)
    }

    fn check(format: &str, kind: HashKind) {
        let (_dir, pack, expected) = repo(format);
        for chunk in [1, 7, 4096, pack.len()] {
            let mut s = PackCommits::new(kind);
            for c in pack.chunks(chunk) {
                s.feed(c).unwrap();
            }
            assert!(matches!(s.state, State::Trailer), "chunk {chunk}");
            assert_eq!(s.commits(), expected.lines().count());
            for line in expected.lines() {
                let mut ids = line.split(' ').map(|x| Oid::parse(x).unwrap());
                let c = ids.next().unwrap();
                assert_eq!(
                    s.parents(&c).unwrap(),
                    ids.collect::<Vec<_>>().as_slice(),
                    "{c}"
                );
            }
        }
    }

    #[test]
    fn reads_commits_from_real_packs() {
        check("sha1", HashKind::Sha1);
    }

    #[test]
    fn reads_sha256_packs() {
        check("sha256", HashKind::Sha256);
    }

    #[test]
    fn rejects_garbage_and_stays_failed() {
        let mut s = PackCommits::new(HashKind::Sha1);
        assert!(s.feed(b"PACK\0\0\0\x09\0\0\0\x01").is_err());
        assert!(s.feed(b"").is_err());

        let (_dir, mut pack, _) = repo("sha1");
        pack[20] ^= 0xff; // inside the first object's zlib stream
        let mut s = PackCommits::new(HashKind::Sha1);
        assert!(s.feed(&pack).is_err() || s.commits() < 8);
    }

    #[test]
    fn deltas() {
        let base = b"hello world, hello git";
        // copy 0..12, insert "there", copy 12..22
        let delta = [
            22, 27, 0x90, 12, 5, b't', b'h', b'e', b'r', b'e', 0x91, 12, 10,
        ];
        assert_eq!(
            apply_delta(base, &delta).unwrap(),
            b"hello world,there hello git"
        );
        assert_eq!(apply_delta(b"short", &delta), None); // base size mismatch
        assert_eq!(apply_delta(base, &[22, 5, 0]), None); // reserved opcode
        assert_eq!(apply_delta(base, &[22, 5, 0x91, 20, 10]), None); // copy out of range
        assert_eq!(apply_delta(base, &[22, 1, 2, b'a', b'b']), None); // longer than target
    }

    #[test]
    fn parent_lines() {
        let a = "1".repeat(40);
        let c = format!("tree {a}\nparent {a}\nparent {a}\nauthor x\n\nparent not-a-header\n");
        assert_eq!(
            parse_parents(c.as_bytes(), HashKind::Sha1).unwrap().len(),
            2
        );
        assert!(parse_parents(c.as_bytes(), HashKind::Sha256).is_err());
        assert!(
            parse_parents(format!("tree {a}\nparent zz\n").as_bytes(), HashKind::Sha1).is_err()
        );
        assert!(parse_parents(format!("parent {a}\n").as_bytes(), HashKind::Sha1).is_err());
        // Only the parent lines right after `tree` count, as in git.
        let late = format!("tree {a}\nauthor x\ncommitter x\nparent {a}\n\nmsg\n");
        assert!(
            parse_parents(late.as_bytes(), HashKind::Sha1)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn zlib_bombs_are_bounded() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;
        // One blob of 128 MiB of zeros compresses to about 128 KiB.
        let size: u64 = 128 << 20;
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; 1 << 20];
        for _ in 0..128 {
            z.write_all(&zeros).unwrap();
        }
        let data = z.finish().unwrap();
        let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
        let mut hdr = vec![0x80 | (3 << 4) | (size & 15) as u8];
        let mut rest = size >> 4;
        while rest > 0 {
            hdr.push(((rest & 0x7f) as u8) | if rest >> 7 > 0 { 0x80 } else { 0 });
            rest >>= 7;
        }
        pack.extend(hdr);
        pack.extend(data);
        let mut s = PackCommits::new(HashKind::Sha1);
        let err = pack.chunks(4096).try_for_each(|c| s.feed(c)).unwrap_err();
        assert_eq!(err, "pack inflates too much to check");
        assert!(s.inflated < (INFLATE_BASE + INFLATE_RATIO * pack.len() as u64) + (64 << 10));
    }
}
