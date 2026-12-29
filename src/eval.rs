//! Decides whether one request is allowed, literally in the order the AWS docs describe.
//! It double-checks what solve.rs finds, so on purpose it shares no logic with it.

use crate::policy::{Cond, Doc, Kind, Piece, Principal, Quantifier, Stmt, pieces};
use crate::value;
use std::collections::BTreeMap;

/// The principal of a request nobody signed.
pub const ANONYMOUS: &str = "Anonymous";

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub action: String,
    pub resource: String,
    /// `AWS:arn:...`, `Service:...` or [`ANONYMOUS`]; None when identity policies are checked
    pub principal: Option<String>,
    /// Lower-cased key → values. A missing key is not in the request.
    pub ctx: BTreeMap<String, Vec<String>>,
}

/// Each layer (policy, boundary, SCP) must allow the request, and none may deny it.
pub type Layers = Vec<Vec<Doc>>;

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Allowed(Vec<String>),
    Denied(Vec<String>),
    /// No statement allows it
    Silent,
}

/// A variable inside NotResource has no value. Two sentences in the AWS docs contradict each other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NullRule {
    /// "causes the statement to be invalid": it does not apply
    Invalid,
    /// "will not match any resource": nothing is excluded, so it applies to every resource
    Applies,
}

pub fn decide(layers: &Layers, r: &Request, rule: NullRule) -> Verdict {
    let hit = |allow: bool, layer: &Vec<Doc>| -> Vec<String> {
        layer
            .iter()
            .flat_map(|d| &d.stmts)
            .filter(|s| s.allow == allow && applies(s, r, rule))
            .map(|s| s.label.clone())
            .collect()
    };
    let denies: Vec<String> = layers.iter().flat_map(|l| hit(false, l)).collect();
    if !denies.is_empty() {
        return Verdict::Denied(denies);
    }
    let allows: Vec<Vec<String>> = layers.iter().map(|l| hit(true, l)).collect();
    if allows.iter().any(Vec::is_empty) {
        return Verdict::Silent;
    }
    Verdict::Allowed(allows.concat())
}

pub fn applies(s: &Stmt, r: &Request, rule: NullRule) -> bool {
    let pats: Vec<_> = s.resources.iter().map(|p| resolve(p, s.vars, r)).collect();
    if s.not_resource && rule == NullRule::Invalid && pats.contains(&None) {
        return false;
    }
    if let Some(list) = &s.principals
        && !list.iter().any(|p| is_principal(p, r.principal.as_deref().unwrap_or("")))
    {
        return false;
    }
    let res = pats.iter().flatten().any(|p| arn_glob(p, &r.resource));
    s.covers_action(&r.action) && res != s.not_resource && s.conds.iter().all(|c| holds(c, r))
}

fn is_principal(entry: &Principal, who: &str) -> bool {
    match entry {
        Principal::Everyone => true,
        Principal::AnySigned => who.starts_with("AWS:"),
        Principal::Exact(e) => e == who,
        Principal::Account { partition, id } => {
            let parts: Vec<&str> = who.splitn(7, ':').collect();
            matches!(parts[..], ["AWS", "arn", p, "iam" | "sts", "", a, _] if p == partition && a == id)
        }
    }
}

/// Replaces variables with values from the request; None if there is no value.
fn resolve(p: &str, vars: bool, r: &Request) -> Option<Vec<Piece>> {
    let mut out = Vec::new();
    for x in pieces(p, vars) {
        match x {
            Piece::Var(k, default) => match (r.ctx.get(&k).map(Vec::as_slice), default) {
                (Some([v]), _) => out.extend(v.chars().map(Piece::Char)),
                (None, Some(d)) => out.extend(d.chars().map(Piece::Char)),
                _ => return None,
            },
            x => out.push(x),
        }
    }
    Some(out)
}

/// In the first five ARN fields, a `*` inside a field stops at ':', and one at its end does not.
fn arn_glob(p: &[Piece], s: &str) -> bool {
    let s: Vec<char> = s.chars().collect();
    let mut row = vec![false; s.len() + 1];
    row[0] = true;
    let mut colons = 0;
    for (i, x) in p.iter().enumerate() {
        let mut next = vec![false; s.len() + 1];
        match x {
            Piece::Star => {
                let last = matches!(p.get(i + 1), None | Some(Piece::Char(':')));
                let crosses = last || colons >= 5;
                for j in 0..=s.len() {
                    next[j] = row[j] || (j > 0 && next[j - 1] && (crosses || s[j - 1] != ':'));
                }
            }
            _ => {
                for j in 1..=s.len() {
                    next[j] = row[j - 1] && one(x, s[j - 1], false);
                }
                colons += (*x == Piece::Char(':')) as usize;
            }
        }
        row = next;
    }
    row[s.len()]
}

fn one(x: &Piece, c: char, ignore_case: bool) -> bool {
    match x {
        Piece::Question => true,
        Piece::Char(p) => {
            *p == c || (ignore_case && p.to_lowercase().to_string() == c.to_lowercase().to_string())
        }
        _ => unreachable!("variables and stars come first"),
    }
}

fn glob(p: &[Piece], s: &[char], ignore_case: bool) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((Piece::Star, rest)) => (0..=s.len()).any(|i| glob(rest, &s[i..], ignore_case)),
        Some((x, rest)) => {
            !s.is_empty() && one(x, s[0], ignore_case) && glob(rest, &s[1..], ignore_case)
        }
    }
}

fn matches_any(c: &Cond, v: &str, r: &Request) -> bool {
    c.values.iter().any(|want| match c.op.kind {
        Kind::Str { ignore_case, wild } => resolve(want, c.vars, r).is_some_and(|mut p| {
            if !wild {
                for x in &mut p {
                    match x {
                        Piece::Star => *x = Piece::Char('*'),
                        Piece::Question => *x = Piece::Char('?'),
                        _ => {}
                    }
                }
            }
            glob(&p, &v.chars().collect::<Vec<_>>(), ignore_case)
        }),
        Kind::Arn => resolve(want, c.vars, r).is_some_and(|p| {
            if p == [Piece::Star] {
                return true;
            }
            let have: Vec<&str> = v.splitn(6, ':').collect();
            let mut want: Vec<Vec<Piece>> = vec![vec![]];
            for x in p {
                if x == Piece::Char(':') && want.len() < 6 {
                    want.push(vec![]);
                } else {
                    want.last_mut().unwrap().push(x);
                }
            }
            have.len() == want.len()
                && want
                    .iter()
                    .zip(have)
                    .all(|(w, h)| glob(w, &h.chars().collect::<Vec<_>>(), false))
        }),
        Kind::Bool => want.eq_ignore_ascii_case(v),
        Kind::Num(cmp) => match (v.parse(), want.parse()) {
            (Ok(v), Ok(w)) => value::compare(cmp, v, w),
            _ => false,
        },
        Kind::Date(cmp) => match (value::date(v), value::date(want)) {
            (Some(v), Some(w)) => value::compare(cmp, v, w),
            _ => false,
        },
        Kind::Ip => match (value::cidr(v), value::cidr(want)) {
            (Some((a, lo, _)), Some((b, from, to))) => a == b && from <= lo && lo <= to,
            _ => false,
        },
        Kind::Null => unreachable!("handled in holds"),
    })
}

pub fn holds(c: &Cond, r: &Request) -> bool {
    let have = r.ctx.get(&c.key).filter(|v| !v.is_empty());
    if c.op.kind == Kind::Null {
        return have.is_none() == c.values[0].eq_ignore_ascii_case("true");
    }
    let ok = |v: &String| matches_any(c, v, r) != c.op.negated;
    match (have, c.op.quant) {
        (None, Some(Quantifier::All)) => true,
        (None, Some(Quantifier::Any)) => c.op.if_exists,
        (None, None) => c.op.negated || c.op.if_exists,
        (Some(vs), Some(Quantifier::All)) => vs.iter().all(ok),
        (Some(vs), _) => vs.iter().any(ok),
    }
}
