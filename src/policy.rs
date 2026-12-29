//! Reads IAM policy JSON. Anything we cannot judge is an error, never silently skipped.

use serde_json::Value;
use std::collections::HashSet;

#[derive(Clone, Debug, Default)]
pub struct Doc {
    pub stmts: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub struct Stmt {
    /// Shown to people: file name plus Sid, or the position when there is no Sid.
    pub label: String,
    pub allow: bool,
    /// `None` in identity policies, SCPs and boundaries.
    pub principals: Option<Vec<Principal>>,
    pub not_action: bool,
    pub actions: Actions,
    pub not_resource: bool,
    pub resources: Vec<String>,
    pub conds: Vec<Cond>,
    /// Does this policy language version know `${...}` variables?
    pub vars: bool,
}

/// Who a resource-based or trust policy statement is about.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Principal {
    /// Any signed-in user or role. No policy says this; it stands for "some other policy allows it".
    AnySigned,
    /// `*`: everyone, signed in or not
    Everyone,
    /// An account ID or its `:root` ARN: any principal in that account
    Account { partition: String, id: String },
    /// Exactly this one, written `Type:value` (`Service:ec2.amazonaws.com`)
    Exact(String),
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Cond {
    /// Lower-cased: condition key names are case-insensitive.
    pub key: String,
    pub op: Op,
    pub values: Vec<String>,
    pub vars: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Quantifier {
    All,
    Any,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind {
    Str { ignore_case: bool, wild: bool },
    Arn,
    Bool,
    Num(Cmp),
    Date(Cmp),
    Ip,
    Null,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Cmp {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Op {
    pub quant: Option<Quantifier>,
    pub negated: bool,
    pub if_exists: bool,
    pub kind: Kind,
}

pub type Res<T> = Result<T, String>;

fn strings(v: &Value, what: &str) -> Res<Vec<String>> {
    let one = |v: &Value| match v {
        Value::String(s) => Ok(s.clone()),
        Value::Bool(_) | Value::Number(_) => Ok(v.to_string()),
        _ => Err(format!("{what}: expected a string, found {v}")),
    };
    match v {
        Value::Array(a) => a.iter().map(one).collect(),
        v => Ok(vec![one(v)?]),
    }
}

fn parse_op(name: &str) -> Res<Op> {
    let unknown = || format!("unknown condition operator {name}");
    let (quant, rest) = match name.split_once(':') {
        Some((q, r)) if q.eq_ignore_ascii_case("ForAllValues") => (Some(Quantifier::All), r),
        Some((q, r)) if q.eq_ignore_ascii_case("ForAnyValue") => (Some(Quantifier::Any), r),
        Some(_) => return Err(unknown()),
        None => (None, name),
    };
    let low = rest.to_ascii_lowercase();
    let (base, if_exists) = match low.strip_suffix("ifexists") {
        Some(b) => (b, true),
        None => (low.as_str(), false),
    };
    let s = |ignore_case, wild| Kind::Str { ignore_case, wild };
    let (kind, negated) = match base {
        "stringequals" | "binaryequals" => (s(false, false), false),
        "stringnotequals" => (s(false, false), true),
        "stringequalsignorecase" => (s(true, false), false),
        "stringnotequalsignorecase" => (s(true, false), true),
        "stringlike" => (s(false, true), false),
        "stringnotlike" => (s(false, true), true),
        "arnequals" | "arnlike" => (Kind::Arn, false),
        "arnnotequals" | "arnnotlike" => (Kind::Arn, true),
        "bool" => (Kind::Bool, false),
        "ipaddress" => (Kind::Ip, false),
        "notipaddress" => (Kind::Ip, true),
        "null" if !if_exists => (Kind::Null, false),
        _ => {
            let (make, cmp): (fn(Cmp) -> Kind, &str) = if let Some(c) = base.strip_prefix("numeric")
            {
                (Kind::Num, c)
            } else if let Some(c) = base.strip_prefix("date") {
                (Kind::Date, c)
            } else {
                return Err(unknown());
            };
            match cmp {
                "equals" => (make(Cmp::Eq), false),
                "notequals" => (make(Cmp::Eq), true),
                "lessthan" => (make(Cmp::Lt), false),
                "lessthanequals" => (make(Cmp::Le), false),
                "greaterthan" => (make(Cmp::Gt), false),
                "greaterthanequals" => (make(Cmp::Ge), false),
                _ => return Err(unknown()),
            }
        }
    };
    Ok(Op { quant, negated, if_exists, kind })
}

/// AWS CLI output wraps the document (`PolicyVersion.Document`, `PolicyDocument`, `Policy`).
fn unwrap(v: &Value) -> &Value {
    for path in ["/PolicyVersion/Document", "/PolicyDocument", "/Policy", "/Document"] {
        if let Some(inner) = v.pointer(path) {
            return inner;
        }
    }
    v
}

/// `name` is put in front of statement labels; empty for none.
///
/// The text may come from a stranger's pull request, and labels and errors reach terminals and CI logs.
pub fn parse(name: &str, text: &str) -> Res<Doc> {
    parse_doc(name, text).map_err(|e| crate::render::clean(&e))
}

fn parse_doc(name: &str, text: &str) -> Res<Doc> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("{name}: not valid JSON: {e}"))?;
    let v = unwrap(&v);
    if let Value::String(inner) = v {
        return parse_doc(name, inner);
    }
    let vars = v.get("Version").and_then(Value::as_str) == Some("2012-10-17");
    let list = match v.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(s @ Value::Object(_)) => vec![s],
        _ => return Err(format!("{name}: no Statement: this is not an IAM policy")),
    };
    let stmts = list
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            let id = match s.get("Sid").and_then(Value::as_str) {
                Some(sid) if !sid.is_empty() => crate::render::clean(sid),
                _ => format!("#{}", i + 1),
            };
            let label = if name.is_empty() { id } else { format!("{name}:{id}") };
            parse_stmt(s, &label, vars).map_err(|e| format!("statement {label}: {e}"))
        })
        .collect::<Res<_>>()?;
    Ok(Doc { stmts })
}

fn parse_principals(v: &Value) -> Res<Vec<Principal>> {
    let map = match v {
        Value::String(s) if s == "*" => return Ok(vec![Principal::Everyone]),
        Value::Object(m) => m,
        _ => return Err("Principal must be \"*\" or an object".into()),
    };
    let mut out = Vec::new();
    for (kind, v) in map {
        if !["AWS", "Service", "Federated", "CanonicalUser"].contains(&kind.as_str()) {
            return Err(format!("unknown principal type {kind}"));
        }
        for p in strings(v, "Principal")? {
            if kind == "AWS" && p == "*" {
                out.push(Principal::Everyone);
                continue;
            }
            if p.contains(['*', '?']) || p.contains("${") {
                return Err(format!("AWS does not accept wildcards or variables in principal {p}"));
            }
            let is_id = |s: &str| s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit());
            let parts: Vec<&str> = p.splitn(6, ':').collect();
            out.push(match parts[..] {
                [id] if kind == "AWS" && is_id(id) => {
                    Principal::Account { partition: "aws".into(), id: id.into() }
                }
                ["arn", partition, "iam", "", id, "root"] if kind == "AWS" && is_id(id) => {
                    Principal::Account { partition: partition.into(), id: id.into() }
                }
                _ => Principal::Exact(format!("{kind}:{p}")),
            });
        }
    }
    Ok(out)
}

fn parse_stmt(s: &Value, label: &str, vars: bool) -> Res<Stmt> {
    let obj = s.as_object().ok_or("a statement must be an object")?;
    const KNOWN: [&str; 8] = [
        "Sid",
        "Effect",
        "Principal",
        "Action",
        "NotAction",
        "Resource",
        "NotResource",
        "Condition",
    ];
    if obj.contains_key("NotPrincipal") {
        return Err("NotPrincipal is not supported".into());
    }
    if let Some(k) = obj.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(format!("unknown element {k}"));
    }
    let allow = match obj.get("Effect").and_then(Value::as_str) {
        Some("Allow") => true,
        Some("Deny") => false,
        _ => return Err("Effect must be Allow or Deny".into()),
    };
    let principals = obj.get("Principal").map(parse_principals).transpose()?;
    let pick = |yes: &str, no: &str| match (obj.get(yes), obj.get(no)) {
        (Some(v), None) => Ok((false, strings(v, yes)?)),
        (None, Some(v)) => Ok((true, strings(v, no)?)),
        _ => Err(format!("exactly one of {yes} and {no} is required")),
    };
    let (not_action, actions) = pick("Action", "NotAction")?;
    // Trust policies and ECR repository policies have no Resource: they are about what they sit on.
    let implied =
        principals.is_some() && !obj.contains_key("Resource") && !obj.contains_key("NotResource");
    let (not_resource, resources) =
        if implied { (false, vec!["*".into()]) } else { pick("Resource", "NotResource")? };
    let mut conds = Vec::new();
    for (op, keys) in obj.get("Condition").and_then(Value::as_object).into_iter().flatten() {
        let op = parse_op(op)?;
        for (key, v) in keys.as_object().ok_or("malformed Condition")? {
            let cond = Cond { key: key.to_lowercase(), op, values: strings(v, key)?, vars };
            crate::value::check(&cond)?;
            conds.push(cond);
        }
    }
    Ok(Stmt {
        label: label.to_string(),
        allow,
        principals,
        not_action,
        actions: Actions::new(actions),
        not_resource,
        resources,
        conds,
        vars,
    })
}

/// A piece of a policy string: wildcards and variables told apart from plain characters.
#[derive(Clone, PartialEq, Debug)]
pub enum Piece {
    Char(char),
    Star,
    Question,
    /// Lower-cased key, and the default value if one is written
    Var(String, Option<String>),
}

/// Splits a policy string, resolving escapes like `${*}` and variables like `${key, 'default'}`.
pub fn pieces(s: &str, vars: bool) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if vars
            && let Some(body) = rest.strip_prefix("${")
            && let Some(end) = body.find('}')
        {
            let inner = &body[..end];
            match inner {
                "*" | "?" | "$" => out.push(Piece::Char(inner.chars().next().unwrap())),
                _ => {
                    let (key, default) = match inner.split_once(',') {
                        Some((k, d)) => (k, Some(d.trim().trim_matches('\'').to_string())),
                        None => (inner, None),
                    };
                    out.push(Piece::Var(key.trim().to_lowercase(), default));
                }
            }
            rest = &body[end + 1..];
            continue;
        }
        out.push(match c {
            '*' => Piece::Star,
            '?' => Piece::Question,
            c => Piece::Char(c),
        });
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// A set of action patterns. Action names are case-insensitive, so they are kept in lower case.
#[derive(Clone, Debug)]
pub struct Actions {
    pub raw: Vec<String>,
    exact: HashSet<String>,
    wild: Vec<String>,
}

impl Actions {
    pub fn new(raw: Vec<String>) -> Actions {
        let (wild, exact): (Vec<String>, Vec<String>) =
            raw.iter().map(|a| a.to_lowercase()).partition(|a| a.contains(['*', '?']));
        Actions { raw, exact: exact.into_iter().collect(), wild }
    }

    fn has(&self, lower: &str) -> bool {
        self.exact.contains(lower) || self.wild.iter().any(|p| simple_match(p, lower))
    }
}

impl Stmt {
    pub fn covers_action(&self, action: &str) -> bool {
        self.actions.has(&action.to_lowercase()) != self.not_action
    }

    /// The strings that may hold variables.
    pub fn texts(&self) -> impl Iterator<Item = &String> {
        self.resources.iter().chain(self.conds.iter().flat_map(|c| &c.values))
    }

    /// (key, default)
    pub fn variables(&self) -> impl Iterator<Item = (String, Option<String>)> {
        self.texts().flat_map(|t| pieces(t, self.vars)).filter_map(|p| match p {
            Piece::Var(k, d) => Some((k, d)),
            _ => None,
        })
    }
}

fn simple_match(p: &str, s: &str) -> bool {
    let (p, s) = (p.as_bytes(), s.as_bytes());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < s.len() {
        if i < p.len() && p[i] == b'*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && (p[i] == b'?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star {
            star = Some((si, sj + 1));
            i = si + 1;
            j = sj + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == b'*')
}
