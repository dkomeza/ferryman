//! The `git-receive-pack` response Ferryman sends when it refuses a push, so that
//! `git push` prints the rule instead of a bare HTTP error (DESIGN.md §5).
//!
//! Every ref gets an `ng` line: refs that broke a rule carry its message, the others say
//! the push was refused as a whole (Ferryman never forwards part of a push). When the
//! client asked for side-band, a human-readable explanation goes to band 2 as well,
//! which `git push` prints as `remote: ...` lines.

use super::{
    commands::Commands,
    pktline::{FLUSH, encode},
    rules::Denial,
};

pub const CONTENT_TYPE: &str = "application/x-git-receive-pack-result";

/// Side-band payloads are capped at 65520 - 4 (header) - 1 (band byte).
const MAX_BAND_DATA: usize = 65515;

/// Builds the response body refusing every update in `cmds` because of `denials`.
pub fn rejection(cmds: &Commands, denials: &[Denial]) -> Vec<u8> {
    let first = denials.first().map(|d| d.ref_name.as_str()).unwrap_or("");
    let mut status = Vec::new();
    status.extend(encode(b"unpack ok\n"));
    for u in &cmds.updates {
        let reason = match denials.iter().find(|d| d.ref_name == u.name) {
            Some(d) => format!("Ferryman [{}]: {}", d.rule, d.message),
            None => format!("Ferryman: push refused because {first} was denied"),
        };
        status.extend(encode(
            clamp(format!("ng {} {}\n", u.name, one_line(&reason))).as_bytes(),
        ));
    }
    status.extend_from_slice(FLUSH);

    let report = cmds.has_capability("report-status") || cmds.has_capability("report-status-v2");
    let band = cmds.has_capability("side-band-64k") || cmds.has_capability("side-band");
    let mut out = Vec::new();
    if band {
        let mut msg = String::from("Ferryman refused this push:\n");
        for d in denials {
            msg.push_str(&format!(
                "  {}: {} (rule {})\n",
                d.ref_name,
                one_line(&d.message),
                d.rule
            ));
        }
        push_band(&mut out, 2, msg.as_bytes());
        if report {
            push_band(&mut out, 1, &status);
        } else {
            push_band(&mut out, 3, b"Ferryman refused this push\n");
        }
        out.extend_from_slice(FLUSH);
    } else if report {
        out = status;
    } else {
        let d = denials.first();
        let msg = d.map_or("push refused".to_string(), |d| {
            format!("{} (rule {})", d.message, d.rule)
        });
        out.extend(encode(
            clamp(format!("ERR Ferryman: {}\n", one_line(&msg))).as_bytes(),
        ));
    }
    out
}

fn push_band(out: &mut Vec<u8>, band: u8, data: &[u8]) {
    for chunk in data.chunks(MAX_BAND_DATA) {
        let mut pkt = Vec::with_capacity(chunk.len() + 1);
        pkt.push(band);
        pkt.extend_from_slice(chunk);
        out.extend(encode(&pkt));
    }
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

/// Keeps a single pkt-line payload well under the protocol limit.
fn clamp(mut s: String) -> String {
    const MAX: usize = 4096;
    if s.len() > MAX {
        let mut cut = MAX - 4;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{
        commands::{Oid, RefUpdate},
        pktline::{self, Pkt},
    };

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";

    fn cmds(caps: &[&str]) -> Commands {
        let up = |name: &str| RefUpdate {
            old: Oid::parse(A).unwrap(),
            new: Oid::parse(B).unwrap(),
            name: name.into(),
        };
        Commands {
            updates: vec![up("refs/heads/main"), up("refs/heads/claude/ok")],
            capabilities: caps.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn denial() -> Vec<Denial> {
        vec![Denial {
            ref_name: "refs/heads/main".into(),
            rule: "git.default_branch",
            message: "pushing to the default branch (main) is never allowed".into(),
        }]
    }

    /// Splits a pkt-line stream into payloads, `None` for flush.
    fn pkts(mut b: &[u8]) -> Vec<Option<Vec<u8>>> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let (p, n) = pktline::read(b).unwrap().unwrap();
            out.push(match p {
                Pkt::Data(d) => Some(d.to_vec()),
                _ => None,
            });
            b = &b[n..];
        }
        out
    }

    fn text(p: &Option<Vec<u8>>) -> String {
        String::from_utf8(p.clone().unwrap()).unwrap()
    }

    #[test]
    fn report_status_lines() {
        let out = rejection(&cmds(&["report-status"]), &denial());
        let p = pkts(&out);
        assert_eq!(p.len(), 4);
        assert_eq!(text(&p[0]), "unpack ok\n");
        assert_eq!(
            text(&p[1]),
            "ng refs/heads/main Ferryman [git.default_branch]: pushing to the default branch (main) is never allowed\n"
        );
        assert_eq!(
            text(&p[2]),
            "ng refs/heads/claude/ok Ferryman: push refused because refs/heads/main was denied\n"
        );
        assert_eq!(p[3], None);
    }

    #[test]
    fn side_band_wraps_report_and_explains() {
        let out = rejection(&cmds(&["report-status", "side-band-64k"]), &denial());
        let p = pkts(&out);
        assert_eq!(p.len(), 3);
        let progress = p[0].clone().unwrap();
        assert_eq!(progress[0], 2);
        let msg = String::from_utf8_lossy(&progress[1..]);
        assert!(msg.contains("rule git.default_branch"), "{msg}");
        let status = p[1].clone().unwrap();
        assert_eq!(status[0], 1);
        assert_eq!(status[1..], rejection(&cmds(&["report-status"]), &denial()));
        assert_eq!(p[2], None);
    }

    #[test]
    fn without_report_status() {
        let out = rejection(&cmds(&[]), &denial());
        let p = pkts(&out);
        assert_eq!(p.len(), 1);
        assert!(text(&p[0]).starts_with("ERR Ferryman: pushing to the default branch"));

        let out = rejection(&cmds(&["side-band-64k"]), &denial());
        let p = pkts(&out);
        assert_eq!(p[1].as_ref().unwrap()[0], 3);
    }

    #[test]
    fn long_messages_are_clamped() {
        let mut d = denial();
        d[0].message = "x\n".repeat(10_000);
        let out = rejection(&cmds(&["report-status"]), &d);
        let p = pkts(&out);
        assert!(p[1].as_ref().unwrap().len() <= 4096);
        assert!(text(&p[1]).ends_with("...\n"));
        assert_eq!(text(&p[1]).matches('\n').count(), 1);
    }
}
