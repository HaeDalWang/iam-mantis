//! Turns one question into a formula and solves it, trying several values for policy variables.

use crate::catalog::{ACCOUNT, Action, Catalog};
use crate::eval::{Layers, NullRule, Request, Verdict, applies, decide};
use crate::policy::{Kind, Piece, Principal, Stmt, pieces};
use crate::solve::{ALWAYS, Expr, Outcome, Problem, Vars, is_global, negate};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub enum Question<'a> {
    /// A request the new policies allow and the old ones do not.
    /// With `rules`, only requests that one of those statements covers.
    NewAccess { old: &'a Layers, rules: Option<&'a [Stmt]> },
    /// A request that is allowed and covered by one of the rules
    Forbidden { rules: &'a [Stmt] },
}

pub struct Engine<'a> {
    now: &'a Layers,
    q: &'a Question<'a>,
    stmts: Vec<&'a Stmt>,
    /// Keys used as a variable anywhere
    keys: BTreeSet<String>,
    /// First: a stand-in for each variable. Middle: other values. Last: "could be anything".
    tries: Vec<(Problem<'a>, HashMap<Vec<bool>, Expr>)>,
}

pub fn stmts(l: &Layers) -> impl Iterator<Item = &Stmt> {
    l.iter().flatten().flat_map(|d| &d.stmts)
}

pub fn all_stmts<'a>(now: &'a Layers, q: &'a Question) -> Vec<&'a Stmt> {
    let mut all: Vec<&Stmt> = stmts(now).collect();
    match q {
        Question::NewAccess { old, rules } => {
            all.extend(stmts(old));
            all.extend(rules.iter().copied().flatten());
        }
        Question::Forbidden { rules } => all.extend(rules.iter()),
    }
    all
}

/// `aws`, plus other partitions the policies name (`arn:aws-cn:...`)
pub fn partitions(all: &[&Stmt]) -> Vec<String> {
    let mut out = vec!["aws".to_string()];
    let principals = all.iter().filter_map(|s| s.principals.as_ref()).flatten();
    let named: Vec<&str> = principals
        .filter_map(|p| match p {
            Principal::Account { partition, .. } => Some(partition.as_str()),
            Principal::Exact(e) => e.split(":arn:").nth(1)?.split(':').next(),
            _ => None,
        })
        .collect();
    for p in all
        .iter()
        .flat_map(|s| s.texts())
        .filter_map(|t| t.strip_prefix("arn:")?.split(':').next())
        .chain(named)
        .filter(|p| p.starts_with("aws-"))
    {
        let names: &[&str] = if p.contains(['*', '?']) { &["aws-cn", "aws-us-gov"] } else { &[p] };
        for n in names {
            if !out.iter().any(|x| x == n) {
                out.push(n.to_string());
            }
        }
    }
    out
}

const MAX_TRIES: usize = 24;

/// Values to try for the variables: a stand-in, values written in conditions on the same key, none
fn assignments(all: &[&Stmt]) -> Vec<Vars> {
    let used: BTreeSet<(String, Option<String>)> = all.iter().flat_map(|s| s.variables()).collect();
    let keys: BTreeSet<String> = used.iter().map(|u| u.0.clone()).collect();
    if keys.is_empty() {
        return vec![Vars::Fixed(BTreeMap::new())];
    }
    let base: BTreeMap<String, Option<String>> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            // the stand-in is one private-use character that no policy text contains
            let symbol = char::from_u32(0xE000 + i as u32).expect("too many variables").to_string();
            (
                k.clone(),
                Some(if is_global(k) && k.ends_with("account") {
                    ACCOUNT.to_string()
                } else {
                    symbol
                }),
            )
        })
        .collect();
    let mut out = vec![base.clone()];
    let mut combined = base.clone();
    let mut absent = base.clone();
    for k in &keys {
        let accounts = all.iter().filter_map(|s| s.principals.as_ref()).flatten().filter_map(|p| {
            let id = match p {
                Principal::Account { id, .. } => id.clone(),
                Principal::Exact(e) => e.split(':').nth(5)?.to_string(),
                _ => return None,
            };
            (k == "aws:principalaccount").then_some(id)
        });
        let written: BTreeSet<String> = all
            .iter()
            .flat_map(|s| &s.conds)
            .filter(|c| {
                c.key == *k && matches!(c.op.kind, Kind::Str { .. } | Kind::Arn | Kind::Bool)
            })
            .flat_map(|c| c.values.iter().map(|v| pieces(v, c.vars)))
            .filter_map(|ps| {
                ps.iter()
                    .map(|p| match p {
                        Piece::Char(c) => Some(*c),
                        Piece::Star | Piece::Question => Some('x'),
                        Piece::Var(..) => None,
                    })
                    .collect()
            })
            .chain(accounts)
            .collect();
        for (i, v) in written.into_iter().enumerate() {
            if i == 0 {
                combined.insert(k.clone(), Some(v.clone()));
            }
            out.push(base.clone());
            out.last_mut().unwrap().insert(k.clone(), Some(v));
        }
        if !ALWAYS.contains(&k.as_str()) {
            absent.insert(k.clone(), None);
            out.push(base.clone());
            out.last_mut().unwrap().insert(k.clone(), None);
        }
    }
    out.insert(1, combined);
    out.insert(2, absent);
    let mut seen = Vec::new();
    for a in out {
        if !seen.contains(&a) && seen.len() < MAX_TRIES {
            seen.push(a);
        }
    }
    let mut out: Vec<Vars> = seen.into_iter().map(Vars::Fixed).collect();
    out.push(Vars::Open(used.into_iter().collect()));
    out
}

impl<'a> Engine<'a> {
    pub fn new(
        catalog: &'a Catalog,
        now: &'a Layers,
        q: &'a Question<'a>,
        partitions: &'a [String],
    ) -> Self {
        let stmts = all_stmts(now, q);
        let resource_based = stmts.iter().any(|s| s.principals.is_some());
        // a variable without a value inside NotResource: solve under both readings
        let unclear = |v: &Vars| {
            let Vars::Fixed(m) = v else { return false };
            stmts
                .iter()
                .filter(|s| s.not_resource)
                .any(|s| s.variables().any(|(k, d)| d.is_none() && m.get(&k) == Some(&None)))
        };
        let mut tries = Vec::new();
        for v in assignments(&stmts) {
            let rules = match &v {
                Vars::Open(_) => vec![None],
                v if unclear(v) => vec![Some(NullRule::Applies), Some(NullRule::Invalid)],
                _ => vec![Some(NullRule::Applies)],
            };
            for rule in rules {
                tries.push((
                    Problem::new(catalog, resource_based, v.clone(), rule, partitions),
                    HashMap::new(),
                ));
            }
        }
        Engine {
            now,
            q,
            keys: stmts.iter().flat_map(|s| s.variables()).map(|v| v.0).collect(),
            stmts,
            tries,
        }
    }

    /// Which statements cover this action. Equal signatures give equal formulas.
    pub fn signature(&self, action: &str) -> Vec<bool> {
        self.stmts.iter().map(|s| s.covers_action(action)).collect()
    }

    fn attempt(
        &mut self,
        i: usize,
        sig: &[bool],
        a: &Action,
        strict: bool,
        uses_vars: bool,
    ) -> Outcome {
        let (p, goals) = &mut self.tries[i];
        if !goals.contains_key(sig) {
            let mut goal = vec![p.allowed(self.now, &a.name)];
            let (old, rules) = match self.q {
                Question::NewAccess { old, rules } => (Some(old), *rules),
                Question::Forbidden { rules } => (None, Some(*rules)),
            };
            goal.extend(old.map(|o| negate(p.allowed(o, &a.name))));
            goal.extend(rules.map(|r| p.any_applies(r.iter(), &a.name)));
            goals.insert(sig.to_vec(), Expr::And(goal));
        }
        p.solve(&goals[sig], a, strict, uses_vars)
    }

    pub fn ask(&mut self, sig: &[bool], a: &Action, strict: bool) -> Outcome {
        // does a covering statement use a variable, or put a condition on a key used as one?
        let uses_vars = self.stmts.iter().zip(sig).any(|(s, on)| {
            *on && (s.variables().next().is_some()
                || s.conds.iter().any(|c| self.keys.contains(&c.key)))
        });
        let first = self.attempt(0, sig, a, strict, uses_vars);
        if !matches!(first, Outcome::Unsat) || !uses_vars {
            return first;
        }
        // no value at all works: done
        let last = self.tries.len() - 1;
        if let Outcome::Unsat = self.attempt(last, sig, a, strict, true) {
            return Outcome::Unsat;
        }
        let mut why = "may open, depending on the value of a policy variable";
        for i in 1..last {
            if let Outcome::Sat(r) = self.attempt(i, sig, a, strict, true) {
                if [NullRule::Applies, NullRule::Invalid].iter().all(|x| self.holds(&r, *x)) {
                    return Outcome::Sat(r);
                }
                why = "may open when a variable inside NotResource has no value (the AWS docs contradict each other here)";
            }
        }
        Outcome::Unknown(why.into())
    }

    /// Is this request really an answer to the question?
    pub fn holds(&self, r: &Request, rule: NullRule) -> bool {
        let allowed = |l: &Layers| matches!(decide(l, r, rule), Verdict::Allowed(_));
        allowed(self.now)
            && match self.q {
                Question::NewAccess { old, rules } => {
                    !allowed(old) && rules.is_none_or(|c| c.iter().any(|s| applies(s, r, rule)))
                }
                Question::Forbidden { rules } => rules.iter().any(|s| applies(s, r, rule)),
            }
    }
}
