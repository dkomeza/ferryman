//! Parsing a GraphQL request and pulling out what the checks need (DESIGN.md §6 GraphQL).
//!
//! Every operation in the document is examined, not only the one `operationName` picks,
//! so a document can't hide a mutation behind a query. Mutation root fields are collected
//! through inline fragments and fragment spreads, with arguments resolved against the
//! request's variables (and the operation's variable defaults). `@skip`/`@include` are
//! ignored: a field counts even if a directive might skip it.

use std::collections::{BTreeMap, HashMap};

use graphql_parser::query::{
    Definition, Document, FragmentDefinition, OperationDefinition, Selection, SelectionSet,
    Value as GqlValue, VariableDefinition,
};
use serde::Deserialize;
use serde_json::{Map, Value};

/// Deepest `{`/`[`/`(` nesting accepted before parsing. The parser is recursive, so this
/// bounds its stack use. Real queries from `gh` stay well under 20.
pub const MAX_DEPTH: usize = 64;

/// Most fields visited while expanding fragments, so nested spreads can't blow up.
pub const MAX_FIELDS: usize = 20_000;

/// Most bytes of resolved argument values materialized across all fields, so a large
/// argument repeated through fragment spreads can't exhaust memory.
pub const MAX_ARGUMENT_BYTES: usize = 4 * 1024 * 1024;

/// The JSON body of `POST /graphql`. Unknown fields are refused so nothing we don't check
/// can reach GitHub.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Request {
    pub query: String,
    #[serde(default)]
    pub variables: Option<Map<String, Value>>,
    #[serde(default)]
    pub operation_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Query,
    Mutation,
}

/// A mutation root field, by schema name (aliases dropped), with resolved arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct RootField {
    pub name: String,
    pub arguments: Map<String, Value>,
}

/// What a parsed request contains.
#[derive(Debug, Clone)]
pub struct Parsed {
    /// Kinds of every operation in the document.
    pub operations: Vec<OpKind>,
    /// Root fields of every mutation in the document.
    pub mutations: Vec<RootField>,
    /// Every field argument in every operation, resolved (for installation routing).
    pub arguments: Vec<Map<String, Value>>,
    /// The document re-printed from the parsed tree. This is what gets forwarded, so
    /// GitHub runs exactly what was checked.
    pub normalized: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    TooDeep,
    /// Fragment expansion visits more than [`MAX_FIELDS`] fields or materializes more than
    /// [`MAX_ARGUMENT_BYTES`] of arguments.
    TooComplex,
    Syntax(String),
    Subscription,
    NoOperation,
    /// Several operations and no (or an unknown) `operationName`.
    OperationName,
    /// A fragment spread names a fragment that doesn't exist, or fragments form a cycle.
    Fragment(String),
    /// The same argument name twice on one field.
    DuplicateArgument(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::TooDeep => write!(f, "the document is nested deeper than {MAX_DEPTH}"),
            ParseError::TooComplex => {
                write!(
                    f,
                    "the document expands to more than {MAX_FIELDS} fields or {MAX_ARGUMENT_BYTES} bytes of arguments"
                )
            }
            ParseError::Syntax(e) => write!(f, "the document can't be parsed: {e}"),
            ParseError::Subscription => write!(f, "subscriptions are not allowed"),
            ParseError::NoOperation => write!(f, "the document has no operation"),
            ParseError::OperationName => write!(
                f,
                "a document with several operations needs an `operationName` naming one of them"
            ),
            ParseError::Fragment(n) => write!(f, "fragment `{n}` is missing or recursive"),
            ParseError::DuplicateArgument(n) => write!(f, "argument `{n}` is given twice"),
        }
    }
}

type Doc<'a> = Document<'a, &'a str>;
type Frags<'a> = HashMap<&'a str, &'a FragmentDefinition<'a, &'a str>>;

pub fn parse(req: &Request) -> Result<Parsed, ParseError> {
    if nesting_depth(&req.query) > MAX_DEPTH {
        return Err(ParseError::TooDeep);
    }
    let doc: Doc = graphql_parser::parse_query(&req.query)
        .map_err(|e| ParseError::Syntax(e.to_string().trim().to_string()))?;

    let mut frags: Frags = HashMap::new();
    let mut ops = Vec::new();
    for d in &doc.definitions {
        match d {
            Definition::Fragment(f) => {
                frags.insert(f.name, f);
            }
            Definition::Operation(o) => ops.push(o),
        }
    }
    if ops.is_empty() {
        return Err(ParseError::NoOperation);
    }
    if ops.len() > 1 {
        let named = req
            .operation_name
            .as_deref()
            .is_some_and(|want| ops.iter().any(|o| op_parts(o).name == Some(want)));
        if !named {
            return Err(ParseError::OperationName);
        }
    }

    let empty = Map::new();
    let supplied = req.variables.as_ref().unwrap_or(&empty);
    let mut out = Parsed {
        operations: Vec::new(),
        mutations: Vec::new(),
        arguments: Vec::new(),
        normalized: doc.to_string(),
    };
    let mut budget = MAX_FIELDS;
    let mut bytes = MAX_ARGUMENT_BYTES;
    for op in ops {
        let OpParts {
            kind, vars, set, ..
        } = op_parts(op);
        let kind = kind.ok_or(ParseError::Subscription)?;
        out.operations.push(kind);
        let vars = resolve_variables(vars, supplied);
        let mut walk = Walk {
            frags: &frags,
            vars: &vars,
            out: &mut out,
            stack: Vec::new(),
            budget: &mut budget,
            bytes: &mut bytes,
        };
        walk.selection_set(set, kind == OpKind::Mutation)?;
    }
    Ok(out)
}

/// The parts of an operation the walk needs.
struct OpParts<'o, 'a> {
    /// `None` for a subscription.
    kind: Option<OpKind>,
    name: Option<&'a str>,
    vars: &'o [VariableDefinition<'a, &'a str>],
    set: &'o SelectionSet<'a, &'a str>,
}

fn op_parts<'o, 'a>(op: &'o OperationDefinition<'a, &'a str>) -> OpParts<'o, 'a> {
    let (kind, name, vars, set) = match op {
        OperationDefinition::SelectionSet(s) => (Some(OpKind::Query), None, &[][..], s),
        OperationDefinition::Query(q) => (
            Some(OpKind::Query),
            q.name,
            &q.variable_definitions[..],
            &q.selection_set,
        ),
        OperationDefinition::Mutation(m) => (
            Some(OpKind::Mutation),
            m.name,
            &m.variable_definitions[..],
            &m.selection_set,
        ),
        OperationDefinition::Subscription(s) => {
            (None, s.name, &s.variable_definitions[..], &s.selection_set)
        }
    };
    OpParts {
        kind,
        name,
        vars,
        set,
    }
}

/// Supplied values win; otherwise the declared default; otherwise null.
fn resolve_variables<'a>(
    defs: &[VariableDefinition<'a, &'a str>],
    supplied: &Map<String, Value>,
) -> Map<String, Value> {
    let none = Map::new();
    defs.iter()
        .map(|d| {
            let v = match supplied.get(d.name) {
                Some(v) => v.clone(),
                None => d
                    .default_value
                    .as_ref()
                    .map_or(Value::Null, |v| to_json(v, &none)),
            };
            (d.name.to_string(), v)
        })
        .collect()
}

struct Walk<'w, 'a> {
    frags: &'w Frags<'a>,
    vars: &'w Map<String, Value>,
    out: &'w mut Parsed,
    /// Fragments being expanded, to catch cycles.
    stack: Vec<&'a str>,
    budget: &'w mut usize,
    bytes: &'w mut usize,
}

impl<'a> Walk<'_, 'a> {
    /// `root` is true while still at the mutation root (through fragments).
    fn selection_set(
        &mut self,
        set: &SelectionSet<'a, &'a str>,
        root: bool,
    ) -> Result<(), ParseError> {
        for item in &set.items {
            match item {
                Selection::Field(f) => {
                    *self.budget = self.budget.checked_sub(1).ok_or(ParseError::TooComplex)?;
                    // Measured before anything is allocated; root fields are stored twice.
                    let size: usize = f
                        .arguments
                        .iter()
                        .map(|(n, v)| n.len() + gql_size(v, self.vars))
                        .sum();
                    let size = if root { size * 2 } else { size };
                    *self.bytes = self.bytes.checked_sub(size).ok_or(ParseError::TooComplex)?;
                    let mut args = Map::new();
                    for (name, v) in &f.arguments {
                        if args
                            .insert(name.to_string(), to_json(v, self.vars))
                            .is_some()
                        {
                            return Err(ParseError::DuplicateArgument(name.to_string()));
                        }
                    }
                    if root {
                        self.out.mutations.push(RootField {
                            name: f.name.to_string(),
                            arguments: args.clone(),
                        });
                    }
                    if !args.is_empty() {
                        self.out.arguments.push(args);
                    }
                    self.selection_set(&f.selection_set, false)?;
                }
                Selection::InlineFragment(i) => self.selection_set(&i.selection_set, root)?,
                Selection::FragmentSpread(s) => {
                    let name = s.fragment_name;
                    let frag = self
                        .frags
                        .get(name)
                        .filter(|_| !self.stack.contains(&name) && self.stack.len() < MAX_DEPTH)
                        .ok_or_else(|| ParseError::Fragment(name.to_string()))?;
                    self.stack.push(name);
                    self.selection_set(&frag.selection_set, root)?;
                    self.stack.pop();
                }
            }
        }
        Ok(())
    }
}

/// A GraphQL value as JSON, with variables substituted (unknown variables become null).
pub fn to_json<'a>(v: &GqlValue<'a, &'a str>, vars: &Map<String, Value>) -> Value {
    match v {
        GqlValue::Variable(n) => vars.get(*n).cloned().unwrap_or(Value::Null),
        GqlValue::Int(n) => n.as_i64().map_or(Value::Null, Value::from),
        GqlValue::Float(f) => Value::from(*f),
        GqlValue::String(s) => Value::String(s.clone()),
        GqlValue::Boolean(b) => Value::Bool(*b),
        GqlValue::Null => Value::Null,
        GqlValue::Enum(e) => Value::String(e.to_string()),
        GqlValue::List(l) => Value::Array(l.iter().map(|x| to_json(x, vars)).collect()),
        GqlValue::Object(o) => Value::Object(object(o, vars)),
    }
}

fn object<'a>(
    o: &BTreeMap<&'a str, GqlValue<'a, &'a str>>,
    vars: &Map<String, Value>,
) -> Map<String, Value> {
    o.iter()
        .map(|(k, v)| (k.to_string(), to_json(v, vars)))
        .collect()
}

/// Rough size in bytes of a value once variables are substituted, without building it.
fn gql_size<'a>(v: &GqlValue<'a, &'a str>, vars: &Map<String, Value>) -> usize {
    match v {
        GqlValue::Variable(n) => vars.get(*n).map_or(8, json_size),
        GqlValue::String(s) => 8 + s.len(),
        GqlValue::Enum(e) => 8 + e.len(),
        GqlValue::List(l) => 8 + l.iter().map(|x| gql_size(x, vars)).sum::<usize>(),
        GqlValue::Object(o) => {
            8 + o
                .iter()
                .map(|(k, x)| k.len() + gql_size(x, vars))
                .sum::<usize>()
        }
        _ => 8,
    }
}

fn json_size(v: &Value) -> usize {
    match v {
        Value::String(s) => 8 + s.len(),
        Value::Array(a) => 8 + a.iter().map(json_size).sum::<usize>(),
        Value::Object(o) => 8 + o.iter().map(|(k, x)| k.len() + json_size(x)).sum::<usize>(),
        _ => 8,
    }
}

/// Maximum nesting of `{`, `[` and `(` outside strings and comments.
pub fn nesting_depth(src: &str) -> usize {
    let b = src.as_bytes();
    let (mut i, mut depth, mut max) = (0, 0usize, 0usize);
    while i < b.len() {
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    // `\"""` is an escaped triple quote inside a block string.
                    i += if b[i..].starts_with(b"\\\"\"\"") {
                        4
                    } else {
                        1
                    };
                }
                i += 2;
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'{' | b'[' | b'(' => {
                depth += 1;
                max = max.max(depth);
            }
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    max
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn req(query: &str) -> Request {
        Request {
            query: query.into(),
            variables: None,
            operation_name: None,
        }
    }

    fn names(p: &Parsed) -> Vec<&str> {
        p.mutations.iter().map(|m| m.name.as_str()).collect()
    }

    #[test]
    fn unknown_body_fields_are_refused() {
        let r: Result<Request, _> =
            serde_json::from_value(json!({"query": "{a}", "extensions": {"persistedQuery": {}}}));
        assert!(r.is_err());
        let r: Request = serde_json::from_value(
            json!({"query": "{a}", "operationName": null, "variables": null}),
        )
        .unwrap();
        assert!(r.variables.is_none());
    }

    #[test]
    fn operations_are_classified() {
        let p = parse(&req("{ viewer { login } }")).unwrap();
        assert_eq!(p.operations, vec![OpKind::Query]);
        assert!(p.mutations.is_empty());
        assert_eq!(
            parse(&req("subscription { x }")).unwrap_err(),
            ParseError::Subscription
        );
        assert!(matches!(
            parse(&req("mutation {")),
            Err(ParseError::Syntax(_))
        ));
        assert_eq!(
            parse(&req("fragment F on Query { a }")).unwrap_err(),
            ParseError::NoOperation
        );
    }

    #[test]
    fn several_operations_need_an_operation_name() {
        let doc = "query A { a } mutation B { closeIssue(input: {}) { x } }";
        assert_eq!(parse(&req(doc)).unwrap_err(), ParseError::OperationName);
        let mut r = req(doc);
        r.operation_name = Some("C".into());
        assert_eq!(parse(&r).unwrap_err(), ParseError::OperationName);
        // Every operation is examined, not only the one picked.
        r.operation_name = Some("A".into());
        let p = parse(&r).unwrap();
        assert_eq!(p.operations, vec![OpKind::Query, OpKind::Mutation]);
        assert_eq!(names(&p), vec!["closeIssue"]);
    }

    #[test]
    fn root_fields_are_found_through_aliases_and_fragments() {
        let doc = r#"mutation {
            ok: mergePullRequest(input: {pullRequestId: "PR_1"}) { clientMutationId }
            ... on Mutation { enablePullRequestAutoMerge(input: {}) { x } }
            ...F
            addComment(input: {}) @skip(if: true) { x }
        }
        fragment F on Mutation { ...G }
        fragment G on Mutation { enqueuePullRequest(input: {}) { x } }"#;
        let p = parse(&req(doc)).unwrap();
        assert_eq!(
            names(&p),
            vec![
                "mergePullRequest",
                "enablePullRequestAutoMerge",
                "enqueuePullRequest",
                "addComment"
            ]
        );
        // Nested fields aren't root fields.
        let p = parse(&req("mutation { a(input: {}) { b(x: 1) { c } } }")).unwrap();
        assert_eq!(names(&p), vec!["a"]);
    }

    #[test]
    fn arguments_resolve_variables_and_defaults() {
        let doc = r#"mutation($input: AddPullRequestReviewInput!, $e: PullRequestReviewEvent = APPROVE, $missing: ID) {
            a: addPullRequestReview(input: $input) { x }
            b: submitPullRequestReview(input: {event: $e, id: $missing, n: 3, f: 1.5, l: [true, null]}) { x }
        }"#;
        let mut r = req(doc);
        r.variables = json!({"input": {"event": "COMMENT"}}).as_object().cloned();
        let p = parse(&r).unwrap();
        assert_eq!(
            p.mutations[0].arguments["input"],
            json!({"event": "COMMENT"})
        );
        assert_eq!(
            p.mutations[1].arguments["input"],
            json!({"event": "APPROVE", "id": null, "n": 3, "f": 1.5, "l": [true, null]})
        );
        assert_eq!(p.arguments.len(), 2);
    }

    #[test]
    fn hostile_documents_are_refused_without_crashing() {
        let cycle = "query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }";
        assert_eq!(
            parse(&req(cycle)).unwrap_err(),
            ParseError::Fragment("A".into())
        );
        assert!(matches!(
            parse(&req("query { ...Nope }")),
            Err(ParseError::Fragment(_))
        ));

        // Each fragment spreads the next one four times: 4^12 fields if expanded naively.
        let mut doc = String::from("query { ...F0 }");
        for i in 0..12 {
            doc += &format!(
                " fragment F{i} on Query {{ ...F{n} ...F{n} ...F{n} ...F{n} }}",
                n = i + 1
            );
        }
        doc += " fragment F12 on Query { a }";
        assert_eq!(parse(&req(&doc)).unwrap_err(), ParseError::TooComplex);

        // A big argument repeated through spreads: few fields, many bytes.
        let big = "x".repeat(200 * 1024);
        let mut doc = format!(
            "mutation {{ ...F0 }} fragment F7 on Mutation {{ addComment(input: {{body: \"{big}\"}}) {{ x }} }}"
        );
        for i in 0..7 {
            doc += &format!(
                " fragment F{i} on Mutation {{ ...F{n} ...F{n} ...F{n} ...F{n} }}",
                n = i + 1
            );
        }
        assert_eq!(parse(&req(&doc)).unwrap_err(), ParseError::TooComplex);
        // The same through a variable.
        let mut r = req(
            "mutation($b: String) { ...F0 } fragment F0 on Mutation { ...F1 ...F1 ...F1 ...F1 } fragment F1 on Mutation { ...F2 ...F2 ...F2 ...F2 } fragment F2 on Mutation { ...F3 ...F3 ...F3 ...F3 } fragment F3 on Mutation { a(body: $b) { x } }",
        );
        r.variables = json!({"b": big}).as_object().cloned();
        assert_eq!(parse(&r).unwrap_err(), ParseError::TooComplex);

        let deep = format!("query {}{}", "{ a ".repeat(100_000), "}".repeat(100_000));
        assert_eq!(parse(&req(&deep)).unwrap_err(), ParseError::TooDeep);

        let dup = "mutation { a(input: {event: COMMENT}, input: {event: APPROVE}) { x } }";
        assert_eq!(
            parse(&req(dup)).unwrap_err(),
            ParseError::DuplicateArgument("input".into())
        );
    }

    #[test]
    fn nesting_depth_skips_strings_and_comments() {
        assert_eq!(nesting_depth("{ a(x: \"{{{{\") { b } }"), 2);
        assert_eq!(nesting_depth("{ a # {{{{\n }"), 1);
        assert_eq!(nesting_depth("{ a(x: \"\"\" {{ \\\"\"\" {{ \"\"\") }"), 2);
        assert_eq!(nesting_depth("{ a(x: \"\\\"{\") }"), 2);
    }

    /// One known difference: the printer writes an integral float such as `2.0` as `2`,
    /// which GitHub coerces back to a float wherever a float is expected.
    #[test]
    fn the_reprinted_document_parses_the_same() {
        for doc in [
            "# c\nquery Q($n: Int = 3) { repository(owner: \"dkomeza\", name: \"ferryman\") { issues(first: $n) { nodes { title } } } x: viewer { login } }",
            "mutation { addComment(input: {subjectId: \"I_1\", body: \"\"\"line one\n  \"quoted\" \\\"\"\" end\"\"\"}) { clientMutationId } }",
            "mutation { a(input: {s: \"tab\\tnew\\nline \\u00e9 \\\\ \\\"\", f: -1.25, e: APPROVE}) { ...F } } fragment F on X { y }",
        ] {
            let a = parse(&req(doc)).unwrap();
            let b = parse(&req(&a.normalized)).unwrap();
            assert_eq!(a.normalized, b.normalized);
            assert_eq!(a.mutations, b.mutations);
            assert_eq!(a.arguments, b.arguments);
        }
    }
}
