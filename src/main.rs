mod catalog;
mod engine;
mod eval;
#[cfg(test)]
mod fuzz;
mod glob;
mod plan;
mod policy;
mod render;
mod report;
mod rules;
mod solve;
mod value;

use catalog::{Catalog, LIST, UNCLASSIFIED, WRITE};
use engine::Question;
use eval::Layers;
use policy::{Doc, Principal, Res, Stmt};
use render::{Item, Output, Style};
use report::{Report, Tier};
use rules::Rule;
use std::collections::HashSet;
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
iam-mantis shows what an AWS policy change newly allows, with a request that proves it.
Runs offline. No AWS account needed.

Usage:
  iam-mantis diff  <old> <new>        what does the new policy allow that the old one did not?
  iam-mantis plan  <plan.json>        the same for every policy in `terraform show -json tfplan`
  iam-mantis check <policy> --forbid <rule>
                                      does this policy allow something it must not?

  A policy is a JSON file, a folder of them, or several joined with commas (their union).
  \"-\" reads standard input.

Options:
  --forbid <rule>   fail only if something forbidden opens. A policy file with Deny statements, or
                    secrets | escalation | public | data-read. Repeatable.
  --with <policy>   an SCP or permissions boundary that applies before and after. Repeatable.
  --managed <dir>   plan only: AWS managed policies, one file each, named like the policy
  --format <f>      text (default), markdown or json
  --all             list every action name
  -V, --version
  -h, --help        for a command: iam-mantis <command> --help

Exit code: 0 nothing opened, 1 something opened, 2 undecided or error";

const HELP: [(&str, &str); 3] = [
    (
        "diff",
        "\
iam-mantis diff <old> <new> [--forbid <rule>] [--with <policy>] [--format <f>] [--all]

Finds requests the new policy allows and the old one does not.

  iam-mantis diff old.json new.json
  git show main:policy.json | iam-mantis diff - policy.json
  iam-mantis diff old/ new/ --with scp.json          several policies on one role, under an SCP
  iam-mantis diff old.json new.json --forbid secrets fail only if secrets become readable",
    ),
    (
        "plan",
        "\
iam-mantis plan <plan.json> [--forbid <rule>] [--with <policy>] [--managed <dir>] [--format <f>] [--all]

Compares every IAM, trust and resource policy a Terraform or OpenTofu plan changes.
Permission changes it cannot judge are listed, and make the exit code 2.

  terraform plan -out tfplan
  terraform show -json tfplan | iam-mantis plan -
  terraform show -json tfplan | iam-mantis plan - --forbid escalation --forbid public

A plan names the AWS managed policies it attaches but does not contain them. Only
AdministratorAccess is known without help. For the others, point --managed at a folder with one
file per policy, for example the \"policies\" folder of https://github.com/zoph-io/IAMTrail.",
    ),
    (
        "check",
        "\
iam-mantis check <policy> --forbid <rule> [--with <policy>] [--format <f>] [--all]

Looks for a request that the policy allows and a rule forbids.

  iam-mantis check role.json --forbid secrets
  iam-mantis check role.json --forbid never.json     never.json: a policy of Deny statements

Built-in rules:",
    ),
];

fn help(command: &str) -> Option<String> {
    let mut text = HELP.iter().find(|h| h.0 == command)?.1.to_string();
    if command == "check" {
        for (name, what) in rules::BUILT_IN {
            text += &format!("\n  {name:<12} {what}");
        }
    }
    Some(text)
}

fn read(path: &str) -> Res<String> {
    if path == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| format!("standard input: {e}"))?;
        return Ok(s);
    }
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn load(spec: &str) -> Res<Vec<Doc>> {
    let mut docs = Vec::new();
    for part in spec.split(',') {
        let path = Path::new(part);
        let mut files = Vec::new();
        if path.is_dir() {
            for e in std::fs::read_dir(path).map_err(|e| format!("{part}: {e}"))? {
                let p = e.map_err(|e| format!("{part}: {e}"))?.path();
                if p.extension().is_some_and(|x| x == "json") {
                    files.push(p.to_string_lossy().into_owned());
                }
            }
            files.sort();
            if files.is_empty() {
                return Err(format!("{part}: no .json file in this folder"));
            }
        } else {
            files.push(part.to_string());
        }
        for f in files {
            let stem = Path::new(&f).file_stem().unwrap_or_default().to_string_lossy();
            let name = if f == "-" { "stdin" } else { &stem };
            docs.push(policy::parse(name, &read(&f)?)?);
        }
    }
    Ok(docs)
}

/// Identity policies and policies with a Principal answer different questions.
fn same_kind(docs: &[&[Doc]], limits: &[Vec<Doc>]) -> Res<()> {
    let all = || docs.iter().copied().flatten().flat_map(|d| &d.stmts);
    let with = all().find(|s| s.principals.is_some());
    let without = all().find(|s| s.principals.is_none());
    if let (Some(a), Some(b)) = (with, without) {
        return Err(format!(
            "{} has a Principal and {} has none: compare identity policies and resource policies separately",
            a.label, b.label
        ));
    }
    let named = |s: &&Stmt| s.principals.as_ref().is_some_and(|p| *p != [Principal::Everyone]);
    match limits.iter().flatten().flat_map(|d| &d.stmts).find(named) {
        Some(s) => {
            Err(format!("{}: a --with policy cannot name a Principal other than \"*\"", s.label))
        }
        None => Ok(()),
    }
}

fn on_itself<'a>(docs: impl Iterator<Item = &'a Doc>) -> bool {
    docs.flat_map(|d| &d.stmts).all(|s| s.principals.is_some() && s.resources == ["*"])
}

fn has_principal(docs: &[Doc]) -> bool {
    docs.iter().flat_map(|d| &d.stmts).any(|s| s.principals.is_some())
}

struct Options {
    limits: Vec<Vec<Doc>>,
    rules: Vec<Rule>,
}

impl Options {
    /// The policy and the limits that apply to it. An SCP or boundary limits the holder of an identity
    /// policy, but not strangers, services and other accounts in a resource policy. Resource control
    /// policies (with a Principal) are the other way round.
    fn layers(&self, main: Vec<Doc>, resource_based: bool) -> Layers {
        let fits = |l: &&Vec<Doc>| has_principal(l) == resource_based;
        std::iter::once(main).chain(self.limits.iter().filter(fits).cloned()).collect()
    }

    /// Something to say if a limit was left out
    fn left_out(&self, resource_based: bool) -> Option<String> {
        let some = self.limits.iter().any(|l| has_principal(l) != resource_based);
        some.then(|| match resource_based {
            true => "SCPs and boundaries in --with do not limit callers from outside, so resource policies were compared without them.".into(),
            false => "Resource control policies in --with say nothing about resources outside the organization, so identity policies were compared without them.".into(),
        })
    }

    fn rule_stmts(&self, catalog: &Catalog, about: &[&Stmt], filter: bool) -> Res<Vec<Stmt>> {
        let all: Res<Vec<Vec<Stmt>>> =
            self.rules.iter().map(|r| r.stmts(catalog, about, filter)).collect();
        Ok(all?.concat())
    }

    fn compare(
        &self,
        catalog: &Catalog,
        old: Vec<Doc>,
        new: Vec<Doc>,
        guardrail: bool,
    ) -> Res<Item> {
        same_kind(&[&old, &new], &self.limits)?;
        let resource_based = has_principal(&old) || has_principal(&new);
        let (old, new) = (self.layers(old, resource_based), self.layers(new, resource_based));
        let report = report::compare(catalog, &old, &new, None)?;
        let on_itself = on_itself(old[0].iter().chain(&new[0]));
        let mut item = Item { report, on_itself, guardrail, ..Default::default() };
        if !self.rules.is_empty() {
            let about: Vec<&Stmt> = old[0].iter().chain(&new[0]).flat_map(|d| &d.stmts).collect();
            let rules = self.rule_stmts(catalog, &about, guardrail)?;
            // nothing new means nothing forbidden is new
            item.broken = Some(if item.report.code() == 0 || rules.is_empty() {
                Report { checked: item.report.checked, ..Default::default() }
            } else {
                report::compare(catalog, &old, &new, Some(&rules))?
            });
        }
        Ok(item)
    }
}

/// The content of an AWS managed policy: from the `--managed` folder, where the file is named like
/// the policy, with or without `.json`.
fn aws_managed(arn: &str, folder: Option<&str>) -> Option<String> {
    let name = arn.strip_prefix("arn:aws:iam::aws:policy/")?.rsplit('/').next()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "+=,.@_-".contains(c);
    if name.starts_with('.') || !name.chars().all(plain) {
        return None;
    }
    let file = |n: String| std::fs::read_to_string(Path::new(folder?).join(n)).ok();
    file(format!("{name}.json")).or_else(|| file(name.into())).or_else(|| {
        // the one policy whose content is common knowledge
        (name == "AdministratorAccess").then(|| {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#
                .into()
        })
    })
}

/// Keeps the exit code meaningful when the output is cut off by `| head`.
fn say(s: &str) {
    let _ = std::io::stdout().write_all(s.as_bytes());
}

fn real_main() -> Res<u8> {
    let mut pos = Vec::new();
    let mut opt = Options { limits: vec![], rules: vec![] };
    let (mut all, mut format, mut want_help) = (false, "text".to_string(), false);
    let mut folder: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut next = || args.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--with" => opt.limits.push(load(&next()?)?),
            "--forbid" => {
                let name = next()?;
                opt.rules.push(match Rule::built_in(&name) {
                    Some(r) => r,
                    None => {
                        if !Path::new(&name).exists() {
                            let names: Vec<&str> = rules::BUILT_IN.iter().map(|b| b.0).collect();
                            return Err(format!(
                                "--forbid {name}: no such file, and not one of {}",
                                names.join(", ")
                            ));
                        }
                        let stmts: Vec<Stmt> =
                            load(&name)?.into_iter().flat_map(|d| d.stmts).collect();
                        if let Some(s) = stmts.iter().find(|s| s.allow) {
                            return Err(format!(
                                "{}: a --forbid file may only contain Deny statements",
                                s.label
                            ));
                        }
                        Rule::File(stmts)
                    }
                });
            }
            "--managed" => {
                let f = next()?;
                if !Path::new(&f).is_dir() {
                    return Err(format!("--managed {f}: not a folder"));
                }
                folder = Some(f);
            }
            "--format" => {
                format = next()?;
                if !["text", "markdown", "json"].contains(&format.as_str()) {
                    return Err(format!("--format {format}: use text, markdown or json"));
                }
            }
            "--all" => all = true,
            "-h" | "--help" => want_help = true,
            "-V" | "--version" => {
                let date = Catalog::load().date;
                say(&format!("iam-mantis {} (AWS catalog of {date})\n", env!("CARGO_PKG_VERSION")));
                return Ok(0);
            }
            s if s.starts_with('-') && s != "-" => {
                return Err(format!("unknown option {s}; see iam-mantis --help"));
            }
            _ => pos.push(a),
        }
    }
    let pos: Vec<&str> = pos.iter().map(String::as_str).collect();
    if want_help || pos.is_empty() {
        let text = pos.first().and_then(|c| help(c)).unwrap_or(USAGE.into());
        if !want_help {
            return Err(text);
        }
        say(&format!("{text}\n"));
        return Ok(0);
    }

    let catalog = Catalog::load();
    let mut out = Output {
        is_check: pos[0] == "check",
        items: vec![],
        skipped: vec![],
        ignored: Default::default(),
        notes: vec![],
        catalog_date: catalog.date.clone(),
        max: if all { usize::MAX } else { 12 },
    };
    match pos[..] {
        ["diff", old, new] => {
            let (old, new) = (load(old)?, load(new)?);
            let mut item = opt.compare(&catalog, old.clone(), new.clone(), false)?;
            let resource_based = has_principal(&old) || has_principal(&new);
            out.notes.extend(opt.left_out(resource_based));
            if format == "text" {
                let back = report::compare(
                    &catalog,
                    &opt.layers(new, resource_based),
                    &opt.layers(old, resource_based),
                    None,
                )?;
                let real = back.findings.iter().filter(|f| f.tier == Tier::Real);
                item.removed = Some(real.map(|f| f.actions.len()).sum());
            }
            out.items.push(item);
        }
        ["check", policy] => {
            if opt.rules.is_empty() {
                return Err("check needs at least one --forbid; see iam-mantis check --help".into());
            }
            let docs = load(policy)?;
            same_kind(&[&docs], &opt.limits)?;
            let resource_based = has_principal(&docs);
            out.notes.extend(opt.left_out(resource_based));
            let now = opt.layers(docs, resource_based);
            let about: Vec<&Stmt> = now[0].iter().flat_map(|d| &d.stmts).collect();
            let rules = opt.rule_stmts(&catalog, &about, false)?;
            if rules.is_empty() {
                let kind = if resource_based { "resource" } else { "identity" };
                return Err(format!("these built-in rules say nothing about {kind} policies"));
            }
            let q = Question::Forbidden { rules: &rules };
            let r = report::run(&catalog, &now, &q, &HashSet::new())?;
            let on_itself = on_itself(now[0].iter());
            out.items.push(Item { broken: Some(r), on_itself, ..Default::default() });
        }
        ["plan", file] => {
            let plan = plan::read(&read(file)?, |arn| aws_managed(arn, folder.as_deref()))?;
            out.ignored = plan.ignored;
            out.skipped = plan.skipped;
            for c in plan.changes {
                let title = c.addresses.into_iter().collect::<Vec<_>>().join(", ");
                let created = c.old.is_empty();
                let left_out = opt.left_out(has_principal(&c.old) || has_principal(&c.new));
                out.notes.extend(left_out.filter(|n| !out.notes.contains(n)));
                match opt.compare(&catalog, c.old, c.new, c.guardrail) {
                    Ok(i) => out.items.push(Item { title, holder: c.holder, created, ..i }),
                    Err(e) => out.skipped.push((title, e)),
                }
            }
        }
        [c, ..] if help(c).is_some() => {
            return Err(format!("wrong number of arguments\n\n{}", help(c).unwrap()));
        }
        _ => return Err(format!("unknown command {}; see iam-mantis --help", pos[0])),
    }
    // worst first
    out.items.sort_by_key(Item::rank);
    if opt.rules.iter().any(|r| matches!(r, Rule::BuiltIn("data-read"))) {
        let blind = |a: &&catalog::Action| a.props & (UNCLASSIFIED | WRITE | LIST) == UNCLASSIFIED;
        let n = catalog.actions.iter().filter(blind).count();
        out.notes.push(format!(
            "data-read leaves out {n} read actions that AWS does not classify. Name the ones you care about in a --forbid file."
        ));
    }
    match format.as_str() {
        "json" => say(&format!("{}\n", out.json())),
        "markdown" => say(&out.markdown()),
        _ => {
            let color = std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                || std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0" && !v.is_empty());
            say(&out.text(&Style::new(color)));
        }
    }
    Ok(out.code())
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
