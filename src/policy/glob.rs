//! Path-style globs for repo patterns, extra-rule paths and branch names.
//!
//! The pattern and the text are split on `/`. A `**` segment matches any number of
//! segments (including none); inside a segment `*` matches any run of characters and
//! `?` matches one character. Matching is case-sensitive; callers lowercase both sides
//! where GitHub is case-insensitive (owner and repo names).

pub fn matches(pattern: &str, text: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let t: Vec<&str> = text.split('/').collect();
    segments(&p, &t)
}

fn segments(p: &[&str], t: &[&str]) -> bool {
    match p.split_first() {
        None => t.is_empty(),
        Some((&"**", rest)) => (0..=t.len()).any(|i| segments(rest, &t[i..])),
        Some((first, rest)) => match t.split_first() {
            Some((seg, trest)) => {
                segment(first.as_bytes(), seg.as_bytes()) && segments(rest, trest)
            }
            None => false,
        },
    }
}

fn segment(p: &[u8], t: &[u8]) -> bool {
    match p.split_first() {
        None => t.is_empty(),
        Some((b'*', rest)) => (0..=t.len()).any(|i| segment(rest, &t[i..])),
        Some((b'?', rest)) => !t.is_empty() && segment(rest, &t[1..]),
        Some((c, rest)) => t.first() == Some(c) && segment(rest, &t[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn segments_and_wildcards() {
        assert!(matches("owner/*", "owner/repo"));
        assert!(!matches("owner/*", "owner/repo/extra"));
        assert!(!matches("owner/*", "other/repo"));
        assert!(matches("claude/*", "claude/fix-1"));
        assert!(!matches("claude/*", "claude/a/b"));
        assert!(matches("claude/**", "claude/a/b"));
        assert!(matches("/repos/*/*/issues/**", "/repos/o/r/issues"));
        assert!(matches(
            "/repos/*/*/issues/**",
            "/repos/o/r/issues/1/labels"
        ));
        assert!(matches("/repos/o/r/re?eases", "/repos/o/r/releases"));
        assert!(matches("feat-*-x", "feat-abc-x"));
        assert!(!matches("feat-*-x", "feat-abc-y"));
        assert!(matches("", ""));
        assert!(!matches("a", ""));
    }
}
