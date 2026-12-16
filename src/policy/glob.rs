//! Path-style globs for repo patterns, extra-rule paths and branch names.
//!
//! The pattern and the text are split on `/`. A `**` segment matches any number of
//! segments (including none); inside a segment `*` matches any run of characters and
//! `?` matches one character. Matching is case-sensitive; callers lowercase both sides
//! where GitHub is case-insensitive (owner and repo names).

pub fn matches(pattern: &str, text: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let t: Vec<&str> = text.split('/').collect();
    wildcard(&p, &t, |p| *p == "**", |p, t| segment(p, t))
}

fn segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    wildcard(&p, &t, |c| *c == '*', |p, t| *p == '?' || p == t)
}

/// Wildcard match in O(|p| * |t|) time, so patterns with many wildcards can't blow up.
/// `star` items match any run of items; other items match one item via `one`.
fn wildcard<P, T>(
    p: &[P],
    t: &[T],
    star: impl Fn(&P) -> bool,
    one: impl Fn(&P, &T) -> bool,
) -> bool {
    // row[j]: does p[..i] match t[..j]?
    let mut row = vec![false; t.len() + 1];
    row[0] = true;
    for pi in p {
        let mut next = vec![false; t.len() + 1];
        if star(pi) {
            let mut any = false;
            for j in 0..=t.len() {
                any |= row[j];
                next[j] = any;
            }
        } else {
            for j in 1..=t.len() {
                next[j] = row[j - 1] && one(pi, &t[j - 1]);
            }
        }
        row = next;
    }
    row[t.len()]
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
        assert!(matches("a/**/b/**", "a/x/y/b"));
        assert!(!matches("a/**/b/**/c", "a/x/b/y"));
    }

    #[test]
    fn question_mark_is_one_character() {
        assert!(matches("caf?", "café"));
        assert!(!matches("caf??", "café"));
    }

    #[test]
    fn many_wildcards_stay_fast() {
        let name = format!("claude/{}", "-".repeat(5000));
        let start = std::time::Instant::now();
        assert!(!matches("claude/*-*-*-*-*-*-fix", &name));
        let path = vec!["x"; 2000].join("/");
        assert!(!matches("**/**/**/**/y", &path));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }
}
