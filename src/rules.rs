//! `--forbid`: things that must never open. Either a policy file of Deny statements or a built-in name.

use crate::catalog::{Catalog, DATA, LIST, WRITE};
use crate::policy::{self, Actions, Principal, Res, Stmt};

pub const BUILT_IN: [(&str, &str); 4] = [
    ("secrets", "read values from Secrets Manager or SSM Parameter Store"),
    ("escalation", "change one's own permissions, or use any role"),
    ("public", "bucket, key or trust policies open to strangers"),
    ("data-read", "read stored data, as classified by AWS (IsDataPlane)"),
];

const GITHUB_SUB: &str = "token.actions.githubusercontent.com:sub";
const GITHUB: &str = "oidc-provider/token.actions.githubusercontent.com";

pub enum Rule {
    BuiltIn(&'static str),
    File(Vec<Stmt>),
}

impl Rule {
    pub fn built_in(name: &str) -> Option<Rule> {
        BUILT_IN.iter().find(|b| b.0 == name).map(|b| Rule::BuiltIn(b.0))
    }

    /// The statements of this rule for policies that consist of `about`.
    /// `filter`: they only decide what passes through (a VPC endpoint), so nobody is let in.
    pub fn stmts(&self, catalog: &Catalog, about: &[&Stmt], filter: bool) -> Res<Vec<Stmt>> {
        let resource_based = about.iter().any(|s| s.principals.is_some());
        let name = match self {
            Rule::File(s) => return Ok(s.clone()),
            Rule::BuiltIn(name) => *name,
        };
        Ok(match name {
            "secrets" => policy::parse(name, include_str!("rules/secrets.json"))?.stmts,
            // a trust policy that names a role is not "use any role"
            "escalation" if resource_based => vec![],
            "escalation" => policy::parse(name, include_str!("rules/escalation.json"))?.stmts,
            "public" if !resource_based || filter => vec![],
            "public" => public(about)?,
            _ => vec![Stmt {
                label: name.into(),
                allow: false,
                principals: None,
                not_action: false,
                actions: Actions::new(
                    catalog
                        .actions
                        .iter()
                        .filter(|a| a.props & (DATA | WRITE | LIST) == DATA)
                        .map(|a| a.name.clone())
                        .collect(),
                ),
                not_resource: false,
                resources: vec!["*".into()],
                conds: vec![],
                vars: true,
            }],
        })
    }
}

/// "Public" means: someone the policies do not name gets in.
fn public(about: &[&Stmt]) -> Res<Vec<Stmt>> {
    let named = |id: &str| {
        about.iter().any(|s| {
            s.texts().any(|t| t.contains(id))
                || s.principals.iter().flatten().any(|p| match p {
                    Principal::Account { id: a, .. } => a == id,
                    Principal::Exact(e) => e.contains(id),
                    Principal::Everyone | Principal::AnySigned => false,
                })
        })
    };
    let stranger = ["444455556666", "777788889999", "222233334444"]
        .into_iter()
        .find(|id| !named(id))
        .ok_or("--forbid public: the policy names every account used as an example stranger")?;
    let mut github: Vec<Principal> = Vec::new();
    for p in about.iter().filter_map(|s| s.principals.as_ref()).flatten() {
        if matches!(p, Principal::Exact(e) if e.ends_with(GITHUB)) && !github.contains(p) {
            github.push(p.clone());
        }
    }
    let text = include_str!("rules/public.json").replace("STRANGER", stranger);
    let mut stmts = policy::parse("public", &text)?.stmts;
    let [_, account, repository] = &mut stmts[..] else {
        return Err("rules/public.json must have three statements".into());
    };
    let everywhere = crate::engine::partitions(about);
    let of = |partition| Principal::Account { partition, id: stranger.into() };
    account.principals = Some(everywhere.into_iter().map(of).collect());
    repository.principals = Some(github);
    // "repo:acme*" without a slash also matches an organization that a stranger can register
    for cond in repository.conds.iter_mut().filter(|c| c.key == GITHUB_SUB) {
        let subs = about.iter().flat_map(|s| &s.conds).filter(|c| c.key == GITHUB_SUB);
        for sub in subs.flat_map(|c| &c.values).filter_map(|v| v.strip_prefix("repo:")) {
            let owner = sub.split('/').next().unwrap_or_default();
            if owner.contains(['*', '?']) && !owner.contains("${") {
                let taken = owner.replace('*', "-someone-else").replace('?', "x");
                cond.values.push(format!("repo:{taken}/*"));
            }
        }
    }
    Ok(stmts)
}
