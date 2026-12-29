//! Output for people (terminal), pull requests (Markdown) and programs (JSON).

use crate::eval::{ANONYMOUS, Request};
use crate::glob::is_symbol;
use crate::report::{ELSEWHERE, FUTURE, Finding, Report, Tier, severity, severity_name};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// One comparison: a pair of files, or one role, bucket or policy of a plan.
#[derive(Default)]
pub struct Item {
    /// Where it comes from (Terraform addresses); empty for `diff` and `check`
    pub title: String,
    /// What it is about: "role app"
    pub holder: String,
    pub created: bool,
    pub guardrail: bool,
    pub report: Report,
    /// With `--forbid`: the part of `report` that breaks a rule. This is what decides the exit code.
    pub broken: Option<Report>,
    /// The policy names no resource because it sits on it: trust and repository policies
    pub on_itself: bool,
    /// Number of actions that lost some access
    pub removed: Option<usize>,
}

pub struct Output {
    /// `check` reports what is allowed now, the others what is new.
    pub is_check: bool,
    pub items: Vec<Item>,
    pub skipped: Vec<(String, String)>,
    /// Changed resources that were not looked at, by type
    pub ignored: BTreeMap<String, usize>,
    pub notes: Vec<String>,
    pub catalog_date: String,
    /// Most action names to list per finding
    pub max: usize,
}

impl Item {
    /// Sort key: broken rules, then the most powerful new access
    pub fn rank(&self) -> impl Ord + use<> {
        let worst = |r: &Report| {
            r.findings
                .iter()
                .filter(|f| f.tier <= Tier::Lifted)
                .map(|f| severity(f.actions[0].1) + 1)
                .max()
        };
        std::cmp::Reverse((self.broken.as_ref().and_then(worst), worst(&self.report)))
    }

    fn code(&self) -> u8 {
        self.broken.as_ref().unwrap_or(&self.report).code()
    }
}

/// Policy text ends up in terminals and pull request comments: keep control characters out.
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '\u{FFFD}' } else { c }).collect()
}

/// Same for Markdown code spans, which a backtick would end.
fn code(s: &str) -> String {
    format!("`{}`", clean(s).replace('`', "'"))
}

/// A request in words.
struct Example {
    action: String,
    resource: String,
    who: Option<String>,
    when: Vec<(String, String)>,
}

fn example(r: &Request, on_itself: bool) -> Example {
    // a key whose value is a private-use character is a policy variable with no particular value
    let vars: BTreeMap<&String, &String> = r
        .ctx
        .iter()
        .filter(|(_, v)| v.len() == 1 && !v[0].is_empty() && v[0].chars().all(is_symbol))
        .map(|(k, v)| (k, &v[0]))
        .collect();
    let show = |s: &str| {
        let mut out = s.replace(FUTURE, "<future>");
        for (k, v) in &vars {
            out = out.replace(v.as_str(), &format!("${{{k}}}"));
        }
        clean(&out)
    };
    let who = r.principal.as_deref().map(|p| match p.split_once(':') {
        _ if p == ANONYMOUS => "anyone, without signing in".to_string(),
        Some(("AWS", arn)) => show(arn),
        Some((_, v)) => show(v),
        None => show(p),
    });
    // told by `who` already
    let implied = ["aws:principaltype", "aws:principalarn", "aws:principalaccount"];
    Example {
        action: show(&r.action),
        resource: match on_itself {
            true if r.action.starts_with("sts:") => "this role".into(),
            true => "this resource".into(),
            false => show(&r.resource),
        },
        who,
        when: r
            .ctx
            .iter()
            .filter(|(k, _)| !vars.contains_key(k))
            .filter(|(k, _)| r.principal.is_none() || !implied.contains(&k.as_str()))
            .map(|(k, v)| {
                (clean(k), if v.is_empty() { "(empty)".into() } else { show(&v.join(", ")) })
            })
            .collect(),
    }
}

const FUTURE_ACTIONS: &str = "Wildcards also cover actions AWS adds later";
const NOTHING_NEW: &str = "No new access";

/// Actions in `all` that have no part in `broken`
fn others(all: &Report, broken: &Report) -> usize {
    let names = |r: &Report| -> BTreeSet<String> {
        r.findings.iter().flat_map(|f| f.actions.iter().map(|a| a.0.clone())).collect()
    };
    names(all).difference(&names(broken)).count()
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// "3 write, 1 data read", most powerful first
fn levels<'a>(findings: impl Iterator<Item = &'a Finding>) -> String {
    let mut count: BTreeMap<u8, (&str, usize)> = BTreeMap::new();
    for (_, p) in findings.flat_map(|f| &f.actions) {
        count.entry(severity(*p)).or_insert((severity_name(*p), 0)).1 += 1;
    }
    let all: Vec<String> = count.values().rev().map(|(n, c)| format!("{c} {n}")).collect();
    all.join(", ")
}

const TIERS: [Tier; 4] = [Tier::Real, Tier::Lifted, Tier::Future, Tier::Unlisted];

fn heading(tier: Tier, n: usize, is_check: bool, guardrail: bool) -> String {
    let n = plural(n, "action");
    match tier {
        Tier::Real if is_check => format!("Forbidden but allowed: {n}"),
        Tier::Real if guardrail => format!("No longer blocked by this guardrail: {n}"),
        Tier::Real => format!("New access: {n}"),
        Tier::Lifted => format!("Deny removed: {n} (opens if another policy allows it)"),
        Tier::Future => FUTURE_ACTIONS.into(),
        Tier::Unlisted => format!("Only with names or formats AWS does not list: {n}"),
    }
}

fn names(f: &Finding, max: usize) -> (Vec<String>, usize) {
    let show = |a: &str| clean(&a.replace(FUTURE, "<future>"));
    let list = f.actions.iter().take(max).map(|a| show(&a.0)).collect();
    (list, f.actions.len().saturating_sub(max))
}

fn before(f: &Finding, is_check: bool) -> Option<String> {
    match f.denied_before.as_slice() {
        _ if is_check => None,
        [] => Some("no statement allowed it".into()),
        by => Some(format!("denied by {}", clean(&by.join(", ")))),
    }
}

/// Styles for a terminal; empty strings when colors are off.
pub struct Style {
    on: bool,
}

impl Style {
    pub fn new(on: bool) -> Style {
        Style { on }
    }
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn red(&self, s: &str) -> String {
        self.paint("1;31", s)
    }
    fn yellow(&self, s: &str) -> String {
        self.paint("1;33", s)
    }
    fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }
}

impl Output {
    pub fn code(&self) -> u8 {
        let codes: Vec<u8> = self.items.iter().map(Item::code).collect();
        match () {
            _ if codes.contains(&1) => 1,
            _ if codes.contains(&2) || !self.skipped.is_empty() => 2,
            _ => 0,
        }
    }

    fn nothing(&self) -> &'static str {
        if self.is_check { "Nothing forbidden is allowed" } else { NOTHING_NEW }
    }

    pub fn text(&self, st: &Style) -> String {
        let mut o = String::new();
        for i in &self.items {
            if !i.title.is_empty() {
                let holder =
                    if i.holder.is_empty() { String::new() } else { format!("  {}", i.holder) };
                let new = if i.created { "  (new)" } else { "" };
                o += &format!("{}{}\n", st.bold(&clean(&i.title)), st.dim(&clean(&(holder + new))));
            }
            match &i.broken {
                None => self.text_report(&i.report, i, st, &mut o),
                Some(b) if self.is_check => self.text_report(b, i, st, &mut o),
                Some(b) => {
                    let others = others(&i.report, b);
                    let n = plural(others, "action");
                    if b.code() != 0 {
                        self.text_report(b, i, st, &mut o);
                        if others > 0 {
                            o += &st.dim(&format!(
                                "Also new, not forbidden: {n}. Run without --forbid to see them.\n"
                            ));
                        }
                    } else if others > 0 {
                        o += &format!(
                            "{} {}\n",
                            st.green("✓ New access, but nothing forbidden"),
                            st.dim(&format!("({n})"))
                        );
                    } else {
                        o += &format!("{}\n", st.green(&format!("✓ {NOTHING_NEW}")));
                    }
                }
            }
            if let Some(n) = i.removed.filter(|n| *n > 0) {
                let n = plural(n, "action");
                o += &st.dim(&format!("Access removed: {n} (swap the two files to see them)\n"));
            }
            o += "\n";
        }
        if !self.skipped.is_empty() {
            o += &format!("{}\n", st.yellow("? Permission changes to check by hand"));
            for (a, why) in &self.skipped {
                o += &format!("  {}: {}\n", clean(a), clean(why));
            }
            o += "\n";
        }
        if self.items.is_empty() && self.skipped.is_empty() {
            o += &format!("{}\n", st.green("✓ No permission changes in this plan"));
        }
        for n in &self.notes {
            o += &st.dim(&format!("{n}\n"));
        }
        if let Some(line) = self.not_looked_at(|k| k.to_string()) {
            o += &st.dim(&format!("{line}\n"));
        }
        while o.contains("\n\n\n") {
            o = o.replace("\n\n\n", "\n\n");
        }
        o
    }

    fn text_report(&self, r: &Report, i: &Item, st: &Style, o: &mut String) {
        if r.code() == 0 {
            let n = plural(r.checked, "action");
            let how = st.dim(&format!("({n} checked, AWS catalog of {})", self.catalog_date));
            *o += &format!("{} {how}\n", st.green(&format!("✓ {}", self.nothing())));
        }
        let field = |name: &str, v: &str| format!("  {} {v}\n", st.dim(&format!("{name:<8}")));
        for tier in TIERS {
            let fs: Vec<&Finding> = r.findings.iter().filter(|f| f.tier == tier).collect();
            if fs.is_empty() {
                continue;
            }
            if tier == Tier::Future {
                let list = self.patterns(&fs, |p| p.to_string());
                *o += &format!("{} {list}\n\n", st.yellow(&format!("● {FUTURE_ACTIONS}:")));
                continue;
            }
            let n = fs.iter().map(|f| f.actions.len()).sum();
            let head = heading(tier, n, self.is_check, i.guardrail);
            *o += &match tier {
                Tier::Real => format!(
                    "{} {}\n",
                    st.red(&format!("● {head}")),
                    st.dim(&format!("({})", levels(fs.iter().copied())))
                ),
                _ => format!("{}\n", st.yellow(&format!("● {head}"))),
            };
            for f in fs {
                let e = example(&f.request, i.on_itself);
                let (list, more) = names(f, self.max);
                let more = if more > 0 { format!(" and {more} more") } else { String::new() };
                *o += "\n";
                *o += &field("actions", &format!("{}{}", list.join(", "), st.dim(&more)));
                *o += &field(
                    "example",
                    &format!("{} on {}", st.bold(&e.action), st.bold(&e.resource)),
                );
                if let Some(who) = &e.who {
                    *o += &field("  by", who);
                }
                for (n, (k, v)) in e.when.iter().enumerate() {
                    *o += &field(if n == 0 { "  when" } else { "" }, &format!("{k} = {v}"));
                }
                *o += &field("allowed", &clean(&f.allowed_by.join(", ")));
                if !f.breaks.is_empty() {
                    *o += &field("breaks", &clean(&f.breaks.join(", ")));
                }
                if let Some(b) = before(f, self.is_check) {
                    *o += &field("before", &b);
                }
            }
            *o += "\n";
        }
        if !r.unknown.is_empty() {
            let n = plural(r.unknown.len(), "action");
            *o +=
                &format!("{}\n", st.yellow(&format!("? Undecided: {n} (this does not mean safe)")));
            for (a, why) in self.undecided(r) {
                *o += &format!("  {a}: {}\n", clean(&why));
            }
            *o += "\n";
        }
    }

    /// Names the types, so that a permission this tool does not know about can be noticed.
    fn not_looked_at(&self, show: impl Fn(&str) -> String) -> Option<String> {
        let n: usize = self.ignored.values().sum();
        let kinds: Vec<String> =
            self.ignored.keys().take(self.max).map(|k| show(&clean(k))).collect();
        let more = self.ignored.len() - kinds.len();
        let more = if more > 0 { format!(" and {more} more types") } else { String::new() };
        let n = (n > 0).then(|| plural(n, "other resource change"))?;
        Some(format!("{n} did not look related to permissions: {}{more}", kinds.join(", ")))
    }

    /// `s3:Get*, s3:Put* and 3 more`
    fn patterns(&self, fs: &[&Finding], show: impl Fn(&str) -> String) -> String {
        let all: Vec<String> = fs
            .iter()
            .flat_map(|f| &f.actions)
            .map(|a| {
                show(&clean(&a.0.replace(&format!("{FUTURE}:{FUTURE}"), "*").replace(FUTURE, "*")))
            })
            .collect();
        let more = all.len().saturating_sub(self.max);
        let list = all[..all.len() - more].join(", ");
        if more > 0 { format!("{list} and {more} more") } else { list }
    }

    /// Undecided actions, one line per reason
    fn undecided(&self, r: &Report) -> Vec<(String, String)> {
        let mut by: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (a, why) in &r.unknown {
            by.entry(why).or_default().push(clean(&a.replace(FUTURE, "<future>")));
        }
        by.into_iter()
            .map(|(why, a)| {
                let more = a.len().saturating_sub(self.max);
                let list = a[..a.len() - more].join(", ");
                (if more > 0 { format!("{list} and {more} more") } else { list }, why.to_string())
            })
            .collect()
    }

    pub fn markdown(&self) -> String {
        let hits = self.items.iter().filter(|i| i.code() == 1).count();
        let rules = self.items.iter().any(|i| i.broken.is_some());
        let mut o = String::from(match (self.code(), rules && !self.is_check) {
            (0, _) => "### ✅ iam-mantis: ",
            (1, _) => "### ❌ iam-mantis: ",
            _ => "### ⚠️ iam-mantis: ",
        });
        o += &match self.code() {
            0 if rules && !self.is_check => "no forbidden access opens".to_string(),
            0 => self.nothing().to_lowercase(),
            1 if self.is_check => "forbidden access is allowed".into(),
            1 if rules => format!("forbidden access opens in {}", plural(hits, "place")),
            1 => format!("new access in {}", plural(hits, "place")),
            _ => "some changes could not be judged".into(),
        };
        o += "\n\n";
        for i in &self.items {
            if !i.title.is_empty() {
                let addresses: Vec<String> = i.title.split(", ").map(code).collect();
                let holder = if i.holder.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", code(&i.holder))
                };
                let new = if i.created { " · new" } else { "" };
                o += &format!("#### {}{holder}{new}\n\n", addresses.join(", "));
            }
            match &i.broken {
                Some(b) if self.is_check => self.markdown_report(b, i, &mut o),
                Some(b) => {
                    if b.code() != 0 {
                        self.markdown_report(b, i, &mut o);
                    }
                    let others = others(&i.report, b);
                    if others > 0 {
                        let n = plural(others, "action");
                        o += &format!("<details><summary>New but not forbidden: {n}</summary>\n\n");
                        self.markdown_report(&i.report, i, &mut o);
                        o += "</details>\n\n";
                    } else if b.code() == 0 {
                        o += &format!("{NOTHING_NEW}.\n\n");
                    }
                }
                None => self.markdown_report(&i.report, i, &mut o),
            }
        }
        if !self.skipped.is_empty() {
            o += "#### Check by hand\n\n";
            for (a, why) in &self.skipped {
                o += &format!("- {}: {}\n", code(a), code(why));
            }
            o += "\n";
        }
        if self.items.is_empty() && self.skipped.is_empty() {
            o += "This plan changes no permissions.\n\n";
        }
        o += &format!("<sub>AWS action catalog of {}.", self.catalog_date);
        if let Some(line) = self.not_looked_at(code) {
            o += &format!(" {line}");
        }
        o + "</sub>\n"
    }

    fn markdown_report(&self, r: &Report, i: &Item, o: &mut String) {
        if r.code() == 0 {
            *o += &format!("{}.\n\n", self.nothing());
        }
        for tier in TIERS {
            let fs: Vec<&Finding> = r.findings.iter().filter(|f| f.tier == tier).collect();
            if fs.is_empty() {
                continue;
            }
            if tier == Tier::Future {
                *o += &format!("{FUTURE_ACTIONS}: {}\n\n", self.patterns(&fs, code));
                continue;
            }
            let n = fs.iter().map(|f| f.actions.len()).sum();
            let kinds = if tier == Tier::Real {
                format!(" — {}", levels(fs.iter().copied()))
            } else {
                String::new()
            };
            *o += &format!("**{}**{kinds}\n\n", heading(tier, n, self.is_check, i.guardrail));
            for f in fs {
                let e = example(&f.request, i.on_itself);
                let (list, more) = names(f, self.max);
                let list: Vec<String> = list.iter().map(|a| code(a)).collect();
                let more = if more > 0 { format!(" and {more} more") } else { String::new() };
                *o += &format!("- {}{more}\n", list.join(", "));
                *o += &format!("  - Example: {} on {}", code(&e.action), code(&e.resource));
                if let Some(who) = &e.who {
                    *o += &format!(" by {}", code(who));
                }
                for (n, (k, v)) in e.when.iter().enumerate() {
                    let word = if n == 0 { "when" } else { "and" };
                    *o += &format!(" {word} {}", code(&format!("{k} = {v}")));
                }
                *o += &format!("\n  - Allowed by {}", code(&f.allowed_by.join(", ")));
                if !f.breaks.is_empty() {
                    *o += &format!(", breaks {}", code(&f.breaks.join(", ")));
                }
                if !f.denied_before.is_empty() && !self.is_check {
                    *o += &format!(", was denied by {}", code(&f.denied_before.join(", ")));
                }
                *o += "\n";
            }
            *o += "\n";
        }
        if !r.unknown.is_empty() {
            let n = plural(r.unknown.len(), "action");
            *o += &format!("**Undecided: {n}** (this does not mean safe)\n\n");
            for (a, why) in self.undecided(r) {
                *o += &format!("- {}: {}\n", code(&a), code(&why));
            }
            *o += "\n";
        }
    }

    pub fn json(&self) -> Value {
        let list = |r: &Report| -> Vec<Value> {
            r.findings
                .iter()
                .map(|f| {
                    json!({
                        "tier": match f.tier {
                            Tier::Real => "real",
                            Tier::Lifted => "deny-removed",
                            Tier::Future => "future-actions",
                            Tier::Unlisted => "unlisted",
                        },
                        "actions": f.actions.iter().map(|a| json!({
                            "name": a.0.replace(FUTURE, "<future>"), "level": severity_name(a.1),
                        })).collect::<Vec<_>>(),
                        "allowed_by": f.allowed_by.iter().filter(|a| *a != ELSEWHERE).collect::<Vec<_>>(),
                        "denied_before_by": f.denied_before,
                        "breaks": f.breaks,
                        "example": {
                            "action": f.request.action.replace(FUTURE, "<future>"),
                            "resource": f.request.resource,
                            "principal": f.request.principal,
                            "context": f.request.ctx,
                        },
                    })
                })
                .collect()
        };
        let unknown = |r: &Report| -> Vec<Value> {
            r.unknown
                .iter()
                .map(|(a, w)| json!({"action": a.replace(FUTURE, "<future>"), "reason": w}))
                .collect()
        };
        json!({
            "format": 1,
            "version": env!("CARGO_PKG_VERSION"),
            "catalog_date": self.catalog_date,
            "exit_code": self.code(),
            "results": self.items.iter().map(|i| json!({
                "addresses": i.title.split(", ").filter(|a| !a.is_empty()).collect::<Vec<_>>(),
                "holder": i.holder,
                "created": i.created,
                "guardrail": i.guardrail,
                "findings": list(&i.report),
                "undecided": unknown(&i.report),
                "forbidden": i.broken.as_ref().map(|b| json!({
                    "findings": list(b), "undecided": unknown(b),
                })),
            })).collect::<Vec<_>>(),
            "ignored": self.ignored,
            "not_checked": self.skipped.iter().map(|(a, w)| json!({"address": a, "reason": w})).collect::<Vec<_>>(),
        })
    }
}
