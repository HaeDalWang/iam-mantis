//! Reads the list of actions that AWS publishes (updated by catalog/build.sh).

use crate::glob::{Class, Pat, Tok, any, lits};
use serde_json::Value;
use std::collections::HashMap;

pub const DATA: u8 = 1;
pub const WRITE: u8 = 2;
pub const PERMISSION: u8 = 4;
pub const LIST: u8 = 8;
/// AWS does not say whether the action touches stored data
pub const UNCLASSIFIED: u8 = 16;

/// The ARN formats of a resource type and the condition keys that come with it
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ResourceType {
    pub formats: Vec<String>,
    pub keys: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Action {
    pub name: String,
    pub props: u8,
    pub types: Vec<ResourceType>,
    pub keys: Vec<String>,
    /// Is it in the catalog?
    pub known: bool,
}

pub struct Catalog {
    pub date: String,
    pub actions: Vec<Action>,
    /// Lower-cased key, cut before its variable part → value type
    types: HashMap<String, String>,
}

/// `aws:ResourceTag/${TagKey}` → `aws:resourcetag/`
fn stem(key: &str) -> String {
    let end = key.find("${").or_else(|| key.find('<')).unwrap_or(key.len());
    key[..end].to_lowercase()
}

pub fn key_listed(listed: &[String], key: &str) -> bool {
    listed.iter().any(|k| {
        k == key || (k.ends_with(['/', ':']) && key.starts_with(k.as_str()) && key.len() > k.len())
    })
}

impl Catalog {
    pub fn load() -> Catalog {
        let v: Value = serde_json::from_str(include_str!("../catalog/catalog.json"))
            .expect("broken built-in catalog: run catalog/build.sh again");
        let list = |v: &Value| -> Vec<String> {
            v.as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect()
        };
        let stems = |v: &Value| list(v).iter().map(|k| stem(k)).collect::<Vec<_>>();
        let mut actions = Vec::new();
        let mut types = HashMap::new();
        for (svc, s) in v["services"].as_object().into_iter().flatten() {
            let mut resources: HashMap<String, ResourceType> = s["resources"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(n, r)| {
                    (n.to_lowercase(), ResourceType { formats: list(&r[0]), keys: stems(&r[1]) })
                })
                .collect();
            // CloudWatch Logs also checks `log-group:NAME:*`, which the catalog does not list (CWL user guide)
            if svc == "logs"
                && let Some(t) = resources.get_mut("log-group")
            {
                let more: Vec<String> = t.formats.iter().map(|f| format!("{f}:*")).collect();
                t.formats.extend(more);
            }
            for (k, t) in s["keys"].as_object().into_iter().flatten() {
                types.insert(stem(k), t.as_str().unwrap_or("String").to_string());
            }
            for a in s["actions"].as_array().into_iter().flatten() {
                actions.push(Action {
                    name: format!("{svc}:{}", a[0].as_str().unwrap_or_default()),
                    props: a[1].as_u64().unwrap_or(0) as u8,
                    types: list(&a[2])
                        .iter()
                        .filter_map(|n| resources.get(&n.to_lowercase()).cloned())
                        .collect(),
                    keys: stems(&a[3]),
                    known: true,
                });
            }
        }
        let date = v["date"].as_str().unwrap_or("?").to_string();
        Catalog { date, actions, types }
    }

    pub fn key_type(&self, key: &str) -> Option<&str> {
        let exact = self.types.get(key);
        exact
            .or_else(|| {
                self.types.iter().find(|(k, _)| key_listed(&[k.to_string()], key)).map(|x| x.1)
            })
            .map(String::as_str)
    }
}

pub const ACCOUNT: &str = "111122223333";

/// Turns an ARN format into a pattern. `pretty` fills in a readable region and account.
pub fn format_pattern(f: &str, partition: &str, pretty: bool) -> Pat {
    let mut out = Pat::new();
    let mut rest = f;
    let mut seg = 0;
    while let Some(c) = rest.chars().next() {
        if let Some(body) = rest.strip_prefix("${")
            && let Some(end) = body.find('}')
        {
            let name = &body[..end];
            rest = &body[end + 1..];
            match seg {
                1 => out.extend(lits(partition)),
                3 if pretty => out.extend(lits("us-east-1")),
                3 => out.extend([Tok::One(Class::Region), Tok::Many(Class::Region)]),
                4 if pretty => out.extend(lits(ACCOUNT)),
                4 => out.extend([Tok::One(Class::Digit); 12]),
                _ => {
                    // names may contain '/' (log groups, secrets, role paths), bucket names may not
                    let class = if rest.starts_with('/') || name == "BucketName" {
                        Class::Part
                    } else if rest.is_empty() && (name.contains("Object") || name.contains("Key")) {
                        Class::Any
                    } else {
                        Class::Seg
                    };
                    out.extend([Tok::One(class), Tok::Many(class)]);
                }
            }
            continue;
        }
        if c == '*' {
            out.extend([Tok::One(Class::Any), Tok::Many(Class::Any)]);
        } else {
            out.push(Tok::Lit(c));
            seg += (c == ':') as usize;
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// `arn:partition:service:region:account:anything`. `service` None: any service.
pub fn any_arn(partition: &str, service: Option<&str>) -> Pat {
    let mut p = lits(&format!("arn:{partition}:"));
    match service {
        Some(s) => p.extend(lits(s)),
        None => p.extend([Tok::One(Class::Part), Tok::Many(Class::Part)]),
    }
    p.push(Tok::Lit(':'));
    p.extend([Tok::Many(Class::Region), Tok::Lit(':'), Tok::Many(Class::Part), Tok::Lit(':')]);
    p.push(Tok::One(Class::Any));
    p.extend(any());
    p
}
