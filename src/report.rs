//! Compares two sets of policies and collects what opened. Every request found is checked again by eval.rs.

use crate::catalog::{Action, Catalog, DATA, LIST, PERMISSION, WRITE};
use crate::engine::{Engine, Question, all_stmts, partitions, stmts};
use crate::eval::{Layers, NullRule, Request, Verdict, applies, decide};
use crate::policy::{Actions, Doc, Principal, Res, Stmt};
use crate::solve::{ALWAYS, Outcome};
use std::collections::{BTreeMap, HashSet};

/// Stands for the name of an action that does not exist yet and only a wildcard can match
pub const FUTURE: char = '§';

/// Label of the made-up statement in [`compare`]
pub const ELSEWHERE: &str = "another policy (assumed)";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Tier {
    /// Action, ARN format and condition keys all fit the AWS catalog
    Real,
    /// A Deny went away. Access opens if some other policy allows it
    Lifted,
    /// A wildcard also covers actions AWS adds later
    Future,
    /// Only possible with a name or format the catalog does not list
    Unlisted,
}

pub struct Finding {
    pub tier: Tier,
    pub actions: Vec<(String, u8)>,
    pub allowed_by: Vec<String>,
    /// Deny statements that blocked it before
    pub denied_before: Vec<String>,
    /// Rules (`--forbid`) that cover it
    pub breaks: Vec<String>,
    /// An example, for the most powerful of the actions
    pub request: Request,
}

/// What findings must share to be shown as one: tier, allowed by, denied before, breaks
type Same = (Tier, Vec<String>, Vec<String>, Vec<String>);

#[derive(Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub unknown: Vec<(String, String)>,
    pub checked: usize,
}

pub fn severity(props: u8) -> u8 {
    match props {
        p if p & PERMISSION != 0 => 4,
        p if p & WRITE != 0 => 3,
        p if p & DATA != 0 && p & LIST == 0 => 2,
        p if p & LIST != 0 => 0,
        _ => 1,
    }
}

pub fn severity_name(props: u8) -> &'static str {
    ["list", "read", "data read", "write", "permissions"][severity(props) as usize]
}

/// Besides the catalog: names only the policies know, and future actions a wildcard would match.
fn extra_actions<'s>(catalog: &Catalog, all: impl Iterator<Item = &'s Stmt>) -> Vec<Action> {
    let known: std::collections::HashSet<String> =
        catalog.actions.iter().map(|a| a.name.to_lowercase()).collect();
    let mut names = BTreeMap::new();
    for p in all.flat_map(|s| &s.actions.raw) {
        let name = if p == "*" {
            format!("{FUTURE}:{FUTURE}")
        } else {
            p.replace('*', &FUTURE.to_string()).replace('?', "x")
        };
        if !known.contains(&name.to_lowercase()) {
            names.entry(name.to_lowercase()).or_insert(name);
        }
    }
    names
        .into_values()
        .map(|name| Action { name, props: 0, types: vec![], keys: vec![], known: false })
        .collect()
}

/// Finds new access, and separately what opens because a Deny went away.
///
/// Removing a Deny from one policy does not make that policy allow more, but access opens if another
/// policy already allowed it. So the Denies are compared once more as if another policy allowed everything.
pub fn compare(
    catalog: &Catalog,
    old: &Layers,
    new: &Layers,
    rules: Option<&[Stmt]>,
) -> Res<Report> {
    let mut report = run(catalog, new, &Question::NewAccess { old, rules }, &HashSet::new())?;
    let resource_based = stmts(old).chain(stmts(new)).any(|s| s.principals.is_some());
    // Only the first layer is replaced. SCPs and boundaries keep blocking.
    let denies = |l: &Layers| -> Layers {
        let mut l = l.clone();
        let everything = Stmt {
            label: ELSEWHERE.into(),
            allow: true,
            principals: resource_based.then(|| vec![Principal::AnySigned]),
            not_action: false,
            actions: Actions::new(vec!["*".into()]),
            not_resource: false,
            resources: vec!["*".into()],
            conds: vec![],
            vars: true,
        };
        l[0].iter_mut().for_each(|d| d.stmts.retain(|s| !s.allow));
        l[0].push(Doc { stmts: vec![everything] });
        l
    };
    if stmts(old).any(|s| !s.allow) {
        // actions already shown as "was denied before" need no second mention
        let shown: HashSet<String> = report
            .findings
            .iter()
            .filter(|f| !f.denied_before.is_empty())
            .flat_map(|f| f.actions.iter().map(|a| a.0.clone()))
            .collect();
        let (old, new) = (denies(old), denies(new));
        let lifted = run(catalog, &new, &Question::NewAccess { old: &old, rules }, &shown)?;
        for mut f in lifted.findings {
            f.tier = Tier::Lifted;
            report.findings.push(f);
        }
        for u in lifted.unknown {
            if !report.unknown.iter().any(|x| x.0 == u.0) {
                report.unknown.push(u);
            }
        }
        report.sort();
    }
    Ok(report)
}

pub fn run(catalog: &Catalog, now: &Layers, q: &Question, skip: &HashSet<String>) -> Res<Report> {
    let all = all_stmts(now, q);
    let policies: Vec<&Stmt> = match q {
        Question::NewAccess { old, .. } => stmts(now).chain(stmts(old)).collect(),
        Question::Forbidden { .. } => stmts(now).collect(),
    };
    let extra = extra_actions(catalog, all.iter().copied());
    let parts = partitions(&all);
    let mut engine = Engine::new(catalog, now, q, &parts);
    let mut groups: BTreeMap<String, (Vec<bool>, Vec<&Action>)> = BTreeMap::new();
    for a in catalog.actions.iter().chain(&extra).filter(|a| !skip.contains(&a.name)) {
        let sig = engine.signature(&a.name);
        let id = format!("{sig:?}{:?}{:?}{}", a.types, a.keys, a.known);
        groups.entry(id).or_insert_with(|| (sig, vec![])).1.push(a);
    }

    let mut report = Report { checked: catalog.actions.len(), ..Default::default() };
    let mut merged: BTreeMap<Same, Finding> = BTreeMap::new();
    for (sig, members) in groups.into_values() {
        let a = *members.iter().rev().max_by_key(|a| severity(a.props)).unwrap();
        let mut tries = vec![];
        if a.known {
            tries.push((true, Tier::Real));
        }
        let future = !a.known && a.name.contains(FUTURE);
        tries.push((false, if future { Tier::Future } else { Tier::Unlisted }));
        for (strict, tier) in tries {
            let request = match engine.ask(&sig, a, strict) {
                Outcome::Unsat => continue,
                Outcome::Unknown(why) => {
                    report.unknown.extend(members.iter().map(|m| (m.name.clone(), why.clone())));
                    break;
                }
                Outcome::Sat(r) => r,
            };
            let (old, rules) = match q {
                Question::NewAccess { old, rules } => (Some(old), rules.unwrap_or_default()),
                Question::Forbidden { rules } => (None, *rules),
            };
            // The rules may have brought in keys that no policy looks at. Keep those that matter.
            let mut request = request;
            for k in request.ctx.keys().cloned().collect::<Vec<_>>() {
                let used = |s: &&Stmt| {
                    s.conds.iter().any(|c| c.key == k) || s.variables().any(|v| v.0 == k)
                };
                // `public` describes a sample stranger; a rule file means what it says
                let ruled = |s: &&Stmt| {
                    ALWAYS.contains(&k.as_str())
                        && !s.label.starts_with("public:")
                        && s.conds.iter().any(|c| c.key == k)
                        && applies(s, &request, NullRule::Applies)
                };
                if policies.iter().any(used) || rules.iter().any(|s| ruled(&s)) {
                    continue;
                }
                let mut less = request.clone();
                less.ctx.remove(&k);
                if engine.holds(&less, NullRule::Applies) {
                    request = less;
                }
            }
            let bug = |what: &str| format!("internal error, please report: {what}: {request:?}");
            let Verdict::Allowed(allowed_by) = decide(now, &request, NullRule::Applies) else {
                return Err(bug("the second evaluator does not allow this example"));
            };
            let denied_before = match old.map(|o| decide(o, &request, NullRule::Applies)) {
                Some(Verdict::Allowed(_)) => return Err(bug("the old policy allows it too")),
                Some(Verdict::Denied(by)) => by,
                Some(Verdict::Silent) | None => vec![],
            };
            let breaks: Vec<String> = rules
                .iter()
                .filter(|s| applies(s, &request, NullRule::Applies))
                .map(|s| s.label.clone())
                .collect();
            if !rules.is_empty() && breaks.is_empty() {
                return Err(bug("no rule covers this example"));
            }
            let f = merged
                .entry((tier, allowed_by.clone(), denied_before.clone(), breaks.clone()))
                .or_insert_with(|| Finding {
                    tier,
                    actions: vec![],
                    allowed_by,
                    denied_before,
                    breaks,
                    request: request.clone(),
                });
            let rank = |x: (&str, u8)| (std::cmp::Reverse(severity(x.1)), x.0.to_string());
            if f.actions.iter().all(|x| rank((&a.name, a.props)) < rank((&x.0, x.1))) {
                f.request = request;
            }
            f.actions.extend(members.iter().map(|m| (m.name.clone(), m.props)));
            break;
        }
    }
    report.findings = merged.into_values().collect();
    for f in &mut report.findings {
        f.actions.sort_by(|a, b| severity(b.1).cmp(&severity(a.1)).then(a.0.cmp(&b.0)));
    }
    report.sort();
    Ok(report)
}

impl Report {
    fn sort(&mut self) {
        self.findings.sort_by_key(|f| (f.tier, std::cmp::Reverse(severity(f.actions[0].1))));
    }

    /// 0 nothing found, 1 found, 2 nothing found but some actions could not be decided
    pub fn code(&self) -> u8 {
        match (self.findings.is_empty(), self.unknown.is_empty()) {
            (false, _) => 1,
            (true, false) => 2,
            (true, true) => 0,
        }
    }
}
