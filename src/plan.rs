//! Finds permission changes in the output of `terraform show -json`.
//!
//! Policies are grouped by what they are attached to (a role, a bucket), not by Terraform address, so
//! renaming a resource or moving a statement between two policies of one role is not a change.
//! Whatever affects permissions and cannot be judged is listed, never dropped.

use crate::policy::{self, Doc, Res};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Attributes that say what a policy is attached to.
const TARGETS: [&str; 18] = [
    "role",
    "user",
    "group",
    "permission_set_arn",
    "bucket",
    "queue_url",
    "key_id",
    "repository",
    "repository_name",
    "secret_arn",
    "function_name",
    "resource_arn",
    "topic_arn",
    "file_system_id",
    "vpc_endpoint_id",
    "domain_name",
    "event_bus_name",
    "policy_name",
];

/// Resources that change who can do what without containing a policy document.
const GRANTS: [&str; 20] = [
    "aws_iam_",
    "aws_ssoadmin_",
    "aws_identitystore_group_membership",
    "aws_organizations_",
    "aws_kms_grant",
    "aws_eks_access_",
    "aws_eks_pod_identity_association",
    "aws_lakeformation_",
    "aws_ram_",
    "aws_rolesanywhere_",
    "aws_verifiedpermissions_",
    "aws_cognito_identity_pool_",
    "aws_lambda_function_url",
    "aws_s3_bucket_acl",
    "aws_s3_object_acl",
    "aws_s3_bucket_public_access_block",
    "aws_s3_account_public_access_block",
    "aws_s3control_access_grant",
    "aws_redshift_data_share",
    "aws_transfer_access",
];

/// Everything the plan says about one role, bucket, managed policy...
#[derive(Default)]
pub struct Change {
    /// "role app"; empty when it is just the resource at `addresses[0]`
    pub holder: String,
    pub addresses: BTreeSet<String>,
    pub old: Vec<Doc>,
    pub new: Vec<Doc>,
    /// SCPs and VPC endpoint policies grant nothing by themselves, they only stop blocking.
    pub guardrail: bool,
}

#[derive(Default)]
pub struct Plan {
    pub changes: Vec<Change>,
    /// (address, why it could not be judged)
    pub skipped: Vec<(String, String)>,
    /// Changes that do not look related to permissions
    pub ignored: usize,
}

struct Resource<'a> {
    address: String,
    kind: String,
    before: &'a Value,
    after: &'a Value,
    unknown: &'a Value,
    /// Its block in the configuration; Null when the plan has none
    config: &'a Value,
    changed: bool,
    deleted: bool,
}

impl Resource<'_> {
    /// Will `attr` be known only after apply? Attributes nobody wrote also look like that, because
    /// the provider fills them in; they do not count.
    fn pending(&self, attr: &str) -> bool {
        let v = &self.unknown[attr];
        let open = *v == true || v.as_array().is_some_and(|a| a.iter().any(has_true));
        open && (self.config.is_null() || !self.config["expressions"][attr].is_null())
    }

    /// `aws_iam_policy.x` for `policy_arn = aws_iam_policy.x.arn`, as a full address prefix.
    fn reference(&self, attr: &str, kind: &str) -> Option<String> {
        let refs = self.config["expressions"][attr]["references"].as_array()?;
        let name = refs.iter().filter_map(Value::as_str).find_map(|r| {
            let mut p = r.split('.');
            (p.next()? == kind).then(|| p.next())?.map(|n| n.split('[').next().unwrap_or(n))
        })?;
        let module = self.address.rfind(&format!("{}.", self.kind)).unwrap_or(0);
        Some(format!("{}{kind}.{name}", &self.address[..module]))
    }
}

fn has_true(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Array(a) => a.iter().any(has_true),
        Value::Object(o) => o.values().any(has_true),
        _ => false,
    }
}

/// `module.a["k"].aws_x.y[0]` → its block in the configuration
fn config<'a>(root: &'a Value, address: &str) -> &'a Value {
    let mut plain = String::new();
    let (mut depth, mut quoted) = (0, false);
    for c in address.chars() {
        match c {
            '"' => quoted = !quoted,
            '[' if !quoted => depth += 1,
            ']' if !quoted => depth -= 1,
            c if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    let mut parts = plain.split('.').peekable();
    let mut module = root;
    while parts.next_if_eq(&"module").is_some() {
        module = &module["module_calls"][parts.next().unwrap_or_default()]["module"];
    }
    let (kind, name) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    module["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["type"] == kind && r["name"] == name && r["mode"] != "data")
        .unwrap_or(&Value::Null)
}

/// Policy documents anywhere inside a value, with the `name` next to them if there is one.
fn documents(v: &Value, name: &str, out: &mut BTreeSet<(String, String)>) {
    match v {
        Value::String(s) if s.contains("\"Statement\"") => {
            out.insert((name.to_string(), s.clone()));
        }
        Value::Array(a) => a.iter().for_each(|v| documents(v, name, out)),
        Value::Object(o) => {
            let name = o.get("name").and_then(Value::as_str).unwrap_or(name);
            o.values().for_each(|v| documents(v, name, out));
        }
        _ => {}
    }
}

/// `aws_lambda_permission` is one Allow statement written as attributes.
fn lambda_statement(v: &Value) -> Option<String> {
    let principal = v["principal"].as_str()?;
    let who = match principal {
        "*" => json!("*"),
        p if p.starts_with("arn:") || p.bytes().all(|b| b.is_ascii_digit()) => json!({"AWS": p}),
        p => json!({"Service": p}),
    };
    let mut cond = serde_json::Map::new();
    for (attr, op, key) in [
        ("source_arn", "ArnLike", "aws:SourceArn"),
        ("source_account", "StringEquals", "aws:SourceAccount"),
        ("principal_org_id", "StringEquals", "aws:PrincipalOrgID"),
        ("event_source_token", "StringEquals", "lambda:EventSourceToken"),
        ("function_url_auth_type", "StringEquals", "lambda:FunctionUrlAuthType"),
    ] {
        if let Some(x) = v[attr].as_str().filter(|x| !x.is_empty()) {
            cond.entry(op).or_insert(json!({}))[key] = json!(x);
        }
    }
    let sid = v["statement_id"].as_str().unwrap_or_default();
    let stmt = json!({"Sid": sid, "Effect": "Allow", "Principal": who, "Action": v["action"],
        "Resource": "*", "Condition": cond});
    Some(json!({"Version": "2012-10-17", "Statement": [stmt]}).to_string())
}

type Texts = BTreeSet<(String, String)>;

#[derive(Default)]
struct Group {
    addresses: BTreeSet<String>,
    old: Texts,
    new: Texts,
    guardrail: bool,
}

/// `managed` finds the content of a policy that is not in the plan, by ARN.
pub fn read(text: &str, managed: impl Fn(&str) -> Option<String>) -> Res<Plan> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("the plan is not JSON: {e}"))?;
    let list = v
        .get("resource_changes")
        .and_then(Value::as_array)
        .ok_or("no resource_changes: pass the output of `terraform show -json <plan file>`")?;
    let root = &v["configuration"]["root_module"];
    let providers = v["configuration"]["provider_config"]
        .as_object()
        .into_iter()
        .flat_map(|o| o.values())
        .filter(|p| p["name"] == "aws")
        .count();
    let mut resources = Vec::new();
    for r in list.iter().filter(|r| r["mode"] != "data") {
        let address = r["address"].as_str().unwrap_or_default().to_string();
        let c = &r["change"];
        let has = |a: &str| c["actions"].as_array().is_some_and(|l| l.iter().any(|x| x == a));
        resources.push(Resource {
            config: config(root, &address),
            address,
            kind: r["type"].as_str().unwrap_or_default().to_string(),
            before: &c["before"],
            after: &c["after"],
            unknown: &c["after_unknown"],
            changed: has("create") || has("update") || has("delete"),
            deleted: has("delete") && !has("create"),
        });
    }

    // customer managed policies in this plan, by ARN
    let mut in_plan: BTreeMap<String, String> = BTreeMap::new();
    for r in resources.iter().filter(|r| r.kind == "aws_iam_policy") {
        for side in [r.before, r.after] {
            if let (Some(arn), Some(doc)) = (side["arn"].as_str(), side["policy"].as_str()) {
                in_plan.insert(arn.into(), doc.into());
            }
        }
    }
    let content = |arn: &str| in_plan.get(arn).cloned().or_else(|| managed(arn));

    let mut plan = Plan::default();
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for r in &resources {
        let mut skip = |why: String| {
            if r.changed {
                plan.skipped.push((r.address.clone(), why));
            }
        };
        // Two provider configurations can be two accounts that both have a role "app". A deleted
        // resource has no configuration left to tell which one it was, so it stays on its own.
        let provider = match r.config["provider_config_key"].as_str() {
            _ if providers < 2 => "",
            Some(key) => key,
            None => &r.address,
        };
        let mut add = |what: String, docs: [Texts; 2], guardrail: bool| {
            let g = groups.entry(format!("{what}\n{provider}")).or_default();
            let [old, new] = docs;
            if r.changed && old != new {
                g.addresses.insert(r.address.clone());
            }
            g.old.extend(old);
            g.new.extend(new);
            g.guardrail |= guardrail;
        };
        let place = |side: &Value, attr: &str| -> String {
            let target = TARGETS.iter().find_map(|t| Some((t, side[*t].as_str()?)));
            let region = side["region"].as_str().map_or(String::new(), |x| format!(" in {x}"));
            let name = side["name"].as_str();
            match (r.kind.as_str(), target, name) {
                ("aws_iam_policy", _, Some(n)) => format!("policy {n}"),
                ("aws_iam_role" | "aws_iam_user" | "aws_iam_group", _, Some(n)) => {
                    let kind = &r.kind["aws_iam_".len()..];
                    let trust = if attr == "assume_role_policy" { " (trust policy)" } else { "" };
                    format!("{kind} {n}{trust}")
                }
                (k, Some((t, n)), _) if k.starts_with("aws_iam_") => format!("{t} {n}"),
                (_, Some((t, n)), _) => {
                    let t = ["_name", "_url", "_arn", "_id"]
                        .iter()
                        .find_map(|x| t.strip_suffix(x))
                        .unwrap_or(t);
                    format!("{} {n}{region}", t.replace('_', " "))
                }
                _ => String::new(),
            }
        };
        // each side goes to its own holder: moving a policy takes it from one role and gives it to another
        let mut both = |attr: &str, old: Texts, new: Texts, guardrail: bool| {
            let at = |side: &Value| match place(side, attr) {
                p if p.is_empty() => format!("\t{}\t{attr}", r.address),
                p => p,
            };
            let (a, b) = (at(r.before), at(r.after));
            if a == b || r.before.is_null() || r.after.is_null() {
                add(if r.after.is_null() { a } else { b }, [old, new], guardrail);
            } else {
                add(a, [old, Texts::new()], guardrail);
                add(b, [Texts::new(), new], guardrail);
            }
        };
        let doc = |side: &Value, attr: &str| {
            let mut out = Texts::new();
            documents(&side[attr], "", &mut out);
            out
        };

        if r.kind == "aws_lambda_permission" {
            let text = |v| lambda_statement(v).map(|t| (String::new(), t)).into_iter().collect();
            let known = ["principal", "action", "function_name"];
            if known.iter().any(|a| r.pending(a) && *a != "function_name") {
                skip("known only after apply".into());
            } else {
                both("", text(r.before), text(r.after), false);
            }
            if ["source_arn", "source_account"].iter().any(|a| r.pending(a)) {
                skip("its source_arn or source_account is known only after apply; compared as if it had none".into());
            }
            continue;
        }

        let attachment = r.kind.starts_with("aws_iam_") && r.kind.ends_with("_policy_attachment");
        let arns: &[&str] = match r.kind.as_str() {
            "aws_iam_role" => &["managed_policy_arns", "permissions_boundary"],
            "aws_iam_user" => &["permissions_boundary"],
            _ if attachment && r.kind != "aws_iam_policy_attachment" => &["policy_arn"],
            _ => &[],
        };
        for attr in arns {
            let list = |side: &Value| -> BTreeSet<String> {
                let v = &side[*attr];
                let many = v.as_array().into_iter().flatten().filter_map(Value::as_str);
                let all = many.chain(v.as_str()).filter(|s| !s.is_empty());
                all.map(String::from).collect()
            };
            let (old, new) = (list(r.before), list(r.after));
            if *attr == "permissions_boundary" {
                if !r.deleted && (old != new || r.pending(attr)) {
                    skip("its permissions boundary changes".into());
                }
                continue;
            }
            if r.pending(attr) {
                // `policy_arn = aws_iam_policy.app.arn` of a policy this plan creates: that policy is
                // compared as new on its own, so there is nothing left to judge here.
                let judged = r.reference(attr, "aws_iam_policy").is_some_and(|p| {
                    let mut it = resources
                        .iter()
                        .filter(|x| {
                            x.address
                                .strip_prefix(&p)
                                .is_some_and(|r| r.is_empty() || r.starts_with('['))
                        })
                        .peekable();
                    it.peek().is_some() && it.all(|x| x.before.is_null() && !x.pending("policy"))
                });
                if !judged {
                    skip("attaches a policy that is known only after apply".into());
                }
                continue;
            }
            let texts = |arns: &BTreeSet<String>| -> Texts {
                let short = |a: &str| a.rsplit('/').next().unwrap_or(a).to_string();
                arns.iter().filter_map(|a| Some((short(a), content(a)?))).collect()
            };
            both(attr, texts(&old), texts(&new), false);
            let moved = !r.before.is_null()
                && !r.after.is_null()
                && place(r.before, attr) != place(r.after, attr);
            let differ = if moved { &old | &new } else { &old ^ &new };
            for arn in differ.iter().filter(|a| content(a).is_none() && !r.deleted) {
                let verb = if new.contains(arn) { "attaches" } else { "detaches" };
                skip(format!("{verb} {arn}, whose content is not in the plan"));
            }
        }

        // The policy went away together with the thing it was on.
        if r.deleted && !r.kind.contains("polic") {
            continue;
        }
        let mut seen = false;
        let keys: BTreeSet<&String> = [r.before, r.after, r.unknown]
            .into_iter()
            .filter_map(Value::as_object)
            .flat_map(|o| o.keys())
            .filter(|k| !k.starts_with("tags"))
            .collect();
        for attr in keys {
            let policy_like =
                attr.contains("polic") && !attr.ends_with("_id") && !attr.contains("arn");
            if policy_like && r.pending(attr) {
                seen = true;
                skip(format!("{attr} is known only after apply"));
                continue;
            }
            let (old, new) = (doc(r.before, attr), doc(r.after, attr));
            if old.is_empty() && new.is_empty() {
                continue;
            }
            seen = true;
            let guardrail =
                r.kind == "aws_organizations_policy" || r.kind.starts_with("aws_vpc_endpoint");
            both(attr, old, new, guardrail);
        }
        let grant = GRANTS.iter().any(|g| r.kind.starts_with(g));
        let holder = ["aws_iam_role", "aws_iam_user", "aws_iam_group"].contains(&r.kind.as_str());
        if seen || holder || !arns.is_empty() {
            continue;
        }
        if grant {
            let what = ["policy_arn", "policy_arns", "principal", "groups"]
                .iter()
                .find(|k| !r.after[**k].is_null())
                .map_or(String::new(), |k| format!(": {k} = {}", r.after[*k]));
            let verb = if r.deleted { "removes" } else { "changes" };
            skip(format!("{verb} a grant this tool does not read{what}"));
        } else if r.changed {
            plan.ignored += 1;
        }
    }

    for (key, g) in groups {
        if g.addresses.is_empty() || g.old == g.new {
            continue;
        }
        let parse =
            |t: &Texts| t.iter().map(|(n, s)| policy::parse(n, s)).collect::<Res<Vec<Doc>>>();
        let what = key.split('\n').next().unwrap_or_default();
        match (parse(&g.old), parse(&g.new)) {
            (Ok(old), Ok(new)) => plan.changes.push(Change {
                holder: if what.starts_with('\t') { String::new() } else { what.into() },
                addresses: g.addresses,
                old,
                new,
                guardrail: g.guardrail,
            }),
            (Err(e), _) | (_, Err(e)) => {
                for a in g.addresses {
                    plan.skipped.push((a, format!("cannot read this policy: {e}")));
                }
            }
        }
    }
    Ok(plan)
}
