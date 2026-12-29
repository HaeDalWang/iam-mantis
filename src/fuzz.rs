//! Compares the solver with brute force on random policies in a small world.
//! If the solver says "none" and brute force finds one request, the test fails.

use crate::catalog::{Action, Catalog, ResourceType};
use crate::engine::{Engine, Question};
use crate::eval::{ANONYMOUS, Layers, NullRule, Request, Verdict, decide};
use crate::policy::parse;
use crate::solve::Outcome;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub struct Rng(pub u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
    fn some<T>(&mut self, max: usize, mut f: impl FnMut(&mut Self) -> T) -> Vec<T> {
        (0..1 + self.below(max)).map(|_| f(self)).collect()
    }
    fn word(&mut self, chars: &str, max: usize) -> String {
        let cs: Vec<char> = chars.chars().collect();
        self.some(max, |r| *r.pick(&cs)).into_iter().collect()
    }
}

const TAG: &str = "aws:PrincipalTag/t";

fn condition(r: &mut Rng) -> (String, Value) {
    let ie = *r.pick(&["", "", "IfExists"]);
    match r.below(10) {
        9 => {
            let op = *r.pick(&[
                "StringEquals",
                "StringNotEquals",
                "StringLike",
                "StringNotLike",
                "ForAnyValue:StringEquals",
                "ForAllValues:StringNotEquals",
            ]);
            let key = if op.starts_with("For") { "aws:TagKeys" } else { TAG };
            let v = ["${aws:username}", "a${aws:username}", "${aws:username, 'b'}", "a"];
            (format!("{op}{ie}"), json!({key: r.some(2, |r| r.pick(&v).to_string())}))
        }
        8 => {
            let op = *r.pick(&["StringEquals", "StringNotEquals", "StringLike"]);
            (format!("{op}{ie}"), json!({"aws:username": r.some(2, |r| r.word("ab", 1))}))
        }
        0 | 1 => {
            let op = *r.pick(&["StringEquals", "StringNotEquals", "StringEqualsIgnoreCase"]);
            (format!("{op}{ie}"), json!({TAG: r.some(2, |r| r.word("aAb", 2))}))
        }
        2 => {
            let op = *r.pick(&["StringLike", "StringNotLike"]);
            (format!("{op}{ie}"), json!({TAG: r.some(2, |r| r.word("ab*?", 3))}))
        }
        3 | 4 => {
            let q = *r.pick(&["ForAllValues", "ForAnyValue"]);
            let op = *r.pick(&["StringEquals", "StringNotEquals", "StringLike", "StringNotLike"]);
            (format!("{q}:{op}{ie}"), json!({"aws:TagKeys": r.some(2, |r| r.word("ab*", 2))}))
        }
        5 => {
            let key = *r.pick(&[TAG, "aws:TagKeys"]);
            ("Null".into(), json!({key: r.pick(&["true", "false"])}))
        }
        6 => {
            let op = *r.pick(&[
                "NumericEquals",
                "NumericNotEquals",
                "NumericLessThan",
                "NumericLessThanEquals",
                "NumericGreaterThan",
                "NumericGreaterThanEquals",
            ]);
            (
                format!("{op}{ie}"),
                json!({"aws:MultiFactorAuthAge": r.some(2, |r| r.below(4).to_string())}),
            )
        }
        _ => {
            let op = *r.pick(&["IpAddress", "NotIpAddress"]);
            let nets =
                ["52.0.0.0/8", "52.0.0.0/9", "52.1.0.0/16", "0.0.0.0/0", "52.1.2.3", "10.0.0.0/8"];
            (format!("{op}{ie}"), json!({"aws:SourceIp": r.some(2, |r| r.pick(&nets).to_string())}))
        }
    }
}

const ACCOUNTS: [&str; 3] = ["111111111111", "222222222222", "333333333333"];

fn who(r: &mut Rng) -> Value {
    let account = *r.pick(&ACCOUNTS[..2]);
    match r.below(8) {
        0 | 1 => json!("*"),
        2 => json!({"AWS": [account]}),
        3 => json!({"AWS": format!("arn:aws:iam::{account}:root")}),
        4 | 5 => json!({"AWS": format!("arn:aws:iam::{account}:role/{}", r.pick(&["a", "b"]))}),
        6 if r.below(4) == 0 => json!({"AWS": format!("arn:aws:iam::{account}:user/u")}),
        6 => json!({"Service": "x.amazonaws.com"}),
        _ => json!({"Federated": "f", "AWS": ACCOUNTS[0]}),
    }
}

/// Conditions that say something about the caller
fn who_condition(r: &mut Rng) -> (String, Value) {
    let ie = *r.pick(&["", "", "IfExists"]);
    let account = |r: &mut Rng| r.pick(&ACCOUNTS[..2]).to_string();
    let equal = *r.pick(&["StringEquals", "StringNotEquals"]);
    match r.below(9) {
        8 => {
            let own = r.pick(&["${aws:PrincipalAccount}", ACCOUNTS[0]]).to_string();
            (format!("{equal}{ie}"), json!({TAG: own}))
        }
        0 | 1 => (format!("{equal}{ie}"), json!({"aws:PrincipalAccount": r.some(2, account)})),
        2 | 3 => {
            let op = *r.pick(&["ArnLike", "ArnNotLike", "StringLike", "StringNotLike"]);
            let arn = |r: &mut Rng| {
                let account = *r.pick(&["*", "1*", ACCOUNTS[0], ACCOUNTS[1]]);
                format!("arn:aws:iam::{account}:role/{}", r.pick(&["*", "a", "b"]))
            };
            (format!("{op}{ie}"), json!({"aws:PrincipalArn": r.some(2, arn)}))
        }
        4 => (format!("{equal}{ie}"), json!({"aws:SourceAccount": account(r)})),
        5 => (format!("{equal}{ie}"), json!({"aws:PrincipalOrgID": "o-1"})),
        6 => {
            (format!("Bool{ie}"), json!({"aws:PrincipalIsAWSService": r.pick(&["true", "false"])}))
        }
        _ => {
            let key = *r.pick(&["aws:PrincipalArn", "aws:PrincipalAccount", "aws:SourceAccount"]);
            ("Null".into(), json!({key: r.pick(&["true", "false"])}))
        }
    }
}

pub fn policy(r: &mut Rng, resource_based: bool) -> Value {
    let stmts = r.some(3, |r| {
        let res = r.some(2, |r| match r.below(8) {
            0 => "*".into(),
            1 => r
                .pick(&[
                    "arn:aws:s3:::${aws:username}*",
                    "arn:aws:s3:::${aws:username, 'b'}/*",
                    "arn:aws:s3:::a${aws:username}",
                ])
                .to_string(),
            2 => format!("arn:aws:s3:::a/{}", r.word("ab/**?", 3)),
            _ => format!("arn:aws:s3:::{}", r.word("ab/**?", 4)),
        });
        let mut s =
            json!({"Effect": if r.below(3) == 0 { "Deny" } else { "Allow" }, "Action": "s3:*"});
        s[if r.below(5) == 0 { "NotResource" } else { "Resource" }] = json!(res);
        if r.below(2) == 0 {
            let one = if resource_based && r.below(4) > 0 { who_condition } else { condition };
            s["Condition"] = Value::Object(r.some(2, one).into_iter().collect());
        }
        if resource_based {
            s["Principal"] = who(r);
        }
        s
    });
    json!({"Version": "2012-10-17", "Statement": stmts})
}

fn words(chars: &[char], max: usize) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut from = 0;
    for _ in 0..max {
        let to = all.len();
        for i in from..to {
            for c in chars {
                all.push(format!("{}{c}", all[i]));
            }
        }
        from = to;
    }
    all.split_off(1)
}

/// All requests to try. Only keys the policies use are varied; requests are made from their number.
type Caller = (Option<String>, BTreeMap<String, Vec<String>>);

struct World {
    names: Vec<String>,
    callers: Vec<Caller>,
    dims: Vec<(&'static str, Vec<Option<Vec<String>>>)>,
}

impl World {
    /// Every kind of caller, with the keys that come with it
    fn callers(text: &str) -> Vec<Caller> {
        let mut out: Vec<Caller> = Vec::new();
        let mut add = |who: &str, keys: &[(&str, &str)]| {
            let keys = keys.iter().filter(|(k, _)| text.contains(k));
            let ctx = keys.map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect();
            out.push((Some(who.to_string()), ctx));
        };
        add(ANONYMOUS, &[("aws:principalaccount", "anonymous")]);
        for account in ACCOUNTS {
            for name in ["role/a", "role/b", "role/c", "user/u"] {
                let arn = format!("arn:aws:iam::{account}:{name}");
                let base = [
                    ("aws:principalaccount", account),
                    ("aws:principalarn", arn.as_str()),
                    ("aws:principalisawsservice", "false"),
                ];
                let who = format!("AWS:{arn}");
                add(&who, &base);
                for org in ["o-1", "o-2"] {
                    add(&who, &[&base[..], &[("aws:principalorgid", org)]].concat());
                }
            }
        }
        for who in ["Service:x.amazonaws.com", "Service:y.amazonaws.com"] {
            let base = [("aws:principalisawsservice", "true")];
            add(who, &base);
            for account in ACCOUNTS {
                add(who, &[base[0], ("aws:sourceaccount", account)]);
            }
        }
        out
    }

    fn new(text: &str, resource_based: bool) -> World {
        let one = |v: &[&str]| -> Vec<Option<Vec<String>>> {
            std::iter::once(None).chain(v.iter().map(|x| Some(vec![x.to_string()]))).collect()
        };
        let mut tags = one(&["a", "b", "c", "ab", "ba", "aa", "bb", "A", "\u{E000}"]);
        for p in [["a", "b"], ["a", "c"], ["b", "c"], ["ab", "c"]] {
            tags.push(Some(p.map(String::from).to_vec()));
        }
        let tag = [
            "a",
            "b",
            "c",
            "A",
            "B",
            "ab",
            "ba",
            "aa",
            "bb",
            "aba",
            "abc",
            "Ab",
            "AA",
            "cab",
            "\u{E000}",
            ACCOUNTS[0],
            ACCOUNTS[2],
            "a\u{E000}",
        ];
        let mut dims = vec![
            ("aws:username", one(&["\u{E000}", "a", "b", "ab"])),
            ("aws:principaltag/t", one(&tag)),
            ("aws:tagkeys", tags),
            ("aws:multifactorauthage", one(&["0", "1", "2", "3", "4"])),
            (
                "aws:sourceip",
                one(&["52.0.0.1", "52.1.0.1", "52.1.2.3", "52.128.0.0", "9.9.9.9", "::1"]),
            ),
        ];
        let text = text.to_lowercase();
        let callers =
            if resource_based { World::callers(&text) } else { vec![(None, BTreeMap::new())] };
        dims.retain(|(k, _)| text.contains(k));
        World { names: words(&['a', 'b', 'c', '/', '\u{E000}'], 3), callers, dims }
    }

    fn len(&self) -> usize {
        self.dims.iter().map(|d| d.1.len()).product::<usize>()
            * self.names.len()
            * self.callers.len()
    }

    fn get(&self, mut i: usize) -> Request {
        let mut take = |n: usize| {
            let x = i % n;
            i /= n;
            x
        };
        let resource = format!("arn:aws:s3:::{}", self.names[take(self.names.len())]);
        let (principal, mut ctx) = self.callers[take(self.callers.len())].clone();
        for (k, vals) in &self.dims {
            let v = &vals[take(vals.len())];
            // only signed-in people and roles have tags and names
            let personal = ["aws:username", "aws:principaltag/t", "aws:multifactorauthage"];
            if principal.as_ref().is_some_and(|p| !p.starts_with("AWS:")) && personal.contains(k) {
                continue;
            }
            if let Some(v) = v {
                ctx.insert(k.to_string(), v.clone());
            }
        }
        Request { action: "s3:Test".into(), resource, principal, ctx }
    }
}

fn compare(seed: u64, rounds: usize, resource_based: bool) -> [usize; 3] {
    let catalog = Catalog::load();
    let action = Action {
        name: "s3:Test".into(),
        props: 0,
        types: vec![ResourceType {
            formats: vec!["arn:${Partition}:s3:::${ObjectName}".into()],
            keys: vec!["aws:tagkeys".into()],
        }],
        keys: vec![],
        known: true,
    };
    let mut r = Rng(seed);
    let (mut sat, mut unsat, mut unknown) = (0, 0, 0);
    while sat + unsat + unknown < rounds {
        let (a, b) = (
            policy(&mut r, resource_based).to_string(),
            policy(&mut r, resource_based).to_string(),
        );
        let world = World::new(&format!("{a}{b}"), resource_based);
        if world.len() > if resource_based { 60_000 } else { 6_000 } {
            continue;
        }
        let old: Layers = vec![vec![parse("old", &a).unwrap()]];
        let new: Layers = vec![vec![parse("new", &b).unwrap()]];
        let q = Question::NewAccess { old: &old, rules: None };
        let parts = vec!["aws".to_string()];
        let mut engine = Engine::new(&catalog, &new, &q, &parts);
        let sig = engine.signature(&action.name);
        let gained = |r: &Request, rule| {
            matches!(decide(&new, r, rule), Verdict::Allowed(_))
                && !matches!(decide(&old, r, rule), Verdict::Allowed(_))
        };
        let rules = [NullRule::Applies, NullRule::Invalid];
        match engine.ask(&sig, &action, true) {
            Outcome::Sat(w) => {
                assert!(
                    rules.iter().all(|x| gained(&w, *x)),
                    "wrong example {w:?}\nold={a}\nnew={b}"
                );
                sat += 1;
            }
            Outcome::Unsat => {
                if let Some(w) = (0..world.len())
                    .map(|i| world.get(i))
                    .find(|r| rules.iter().any(|x| gained(r, *x)))
                {
                    panic!("missed {w:?}\nold={a}\nnew={b}");
                }
                unsat += 1;
            }
            // Not wrong, but useless if it happens a lot. Counted below.
            Outcome::Unknown(_) => unknown += 1,
        }
    }
    [sat, unsat, unknown]
}

/// One thread per seed. IAM_MANTIS_FUZZ sets the rounds per thread.
fn against_brute_force(resource_based: bool) {
    let rounds = std::env::var("IAM_MANTIS_FUZZ").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let threads: Vec<_> = (1..=8u64)
        .map(|s| s * 0x9E37_79B9_7F4A_7C15)
        .map(|seed| std::thread::spawn(move || compare(seed, rounds, resource_based)))
        .collect();
    let mut total = [0; 3];
    for t in threads {
        let part = t.join().unwrap();
        (0..3).for_each(|i| total[i] += part[i]);
    }
    let [sat, unsat, unknown] = total;
    println!("found {sat}, none {unsat}, undecided {unknown}");
    assert!(unsat > 50, "too few cases of \"none\": {unsat}");
    assert!(unknown * 50 < sat + unsat, "undecided too often: {unknown}");
}

#[test]
fn identity_policies_match_brute_force() {
    against_brute_force(false);
}

#[test]
fn resource_policies_match_brute_force() {
    against_brute_force(true);
}

/// Writes cases for other evaluators: IAM_MANTIS_CASES=<file> cargo test --release dump_cases -- --ignored
/// Add IAM_MANTIS_RESOURCE=1 for resource policies.
#[test]
#[ignore]
fn dump_cases() {
    let resource_based = std::env::var_os("IAM_MANTIS_RESOURCE").is_some();
    let path = std::env::var("IAM_MANTIS_CASES").expect("set IAM_MANTIS_CASES to a file path");
    let mut r = Rng(0xDEAD_BEEF_1234_5678);
    let mut out = String::new();
    for _ in 0..3000 {
        let p = policy(&mut r, resource_based);
        let text = p.to_string();
        let world = World::new(&text, resource_based);
        let layers: Layers = vec![vec![parse("p", &text).unwrap()]];
        for _ in 0..4 {
            let mut req = world.get(r.below(world.len()));
            // iam-simulate only accepts object ARNs of the form bucket/key
            req.resource = req.resource.replace(":::", ":::a/");
            let verdict = |rule| match decide(&layers, &req, rule) {
                Verdict::Allowed(_) => "Allowed",
                Verdict::Denied(_) => "ExplicitlyDenied",
                Verdict::Silent => "ImplicitlyDenied",
            };
            let (v, other) = (verdict(NullRule::Applies), verdict(NullRule::Invalid));
            out += &json!({"policy": p, "resource": req.resource, "who": req.principal, "ctx": req.ctx, "want": v, "want_if_invalid": other})
                .to_string()
                .replace('\u{E000}', "u");
            out.push('\n');
        }
    }
    std::fs::write(path, out).unwrap();
}
