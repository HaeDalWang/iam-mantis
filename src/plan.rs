//! Finds permission changes in the output of `terraform show -json`.
//!
//! Policies are grouped by what they are attached to (a role, a bucket), not by Terraform address, so
//! renaming a resource or moving a statement between two policies of one role is not a change.
//! Whatever affects permissions and cannot be judged is listed, never dropped.

use crate::policy::{self, Doc, Res};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// What a policy of this resource type is attached to: the attributes that identify it, all of them.
/// Types that are not listed are compared by Terraform address.
const HOLDERS: [(&str, &str, &[&str]); 22] = [
    ("aws_iam_policy", "policy", &["name"]),
    ("aws_iam_role", "role", &["name"]),
    ("aws_iam_user", "user", &["name"]),
    ("aws_iam_group", "group", &["name"]),
    ("aws_iam_role_policy", "role", &["role"]),
    ("aws_iam_user_policy", "user", &["user"]),
    ("aws_iam_group_policy", "group", &["group"]),
    ("aws_iam_role_policy_attachment", "role", &["role"]),
    ("aws_iam_user_policy_attachment", "user", &["user"]),
    ("aws_iam_group_policy_attachment", "group", &["group"]),
    ("aws_ssoadmin_permission_set_inline_policy", "permission set", &["permission_set_arn"]),
    ("aws_s3_bucket_policy", "bucket", &["bucket"]),
    ("aws_sqs_queue_policy", "queue", &["queue_url"]),
    ("aws_sns_topic_policy", "topic", &["arn"]),
    ("aws_kms_key_policy", "key", &["key_id"]),
    ("aws_ecr_repository_policy", "repository", &["repository"]),
    ("aws_secretsmanager_secret_policy", "secret", &["secret_arn"]),
    ("aws_efs_file_system_policy", "file system", &["file_system_id"]),
    ("aws_glacier_vault_lock", "vault", &["vault_name"]),
    ("aws_vpc_endpoint", "VPC endpoint", &["id"]),
    ("aws_vpc_endpoint_policy", "VPC endpoint", &["vpc_endpoint_id"]),
    ("aws_lambda_permission", "function", &["function_name", "qualifier"]),
];

/// Resources that change who can do what without containing a policy document: a part of their name.
const GRANTS: [&str; 37] = [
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
    "aws_lambda_layer_version_permission",
    "aws_cloudwatch_event_permission",
    "aws_ami_launch_permission",
    "aws_snapshot_create_volume_permission",
    "aws_vpc_endpoint_service_allowed_principal",
    "aws_opensearchserverless_access_policy",
    "aws_opensearch_authorize_vpc_endpoint_access",
    "aws_s3_bucket_acl",
    "aws_s3_object_acl",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_ownership_controls",
    "aws_s3_account_public_access_block",
    "aws_s3control_access_grant",
    "aws_ebs_snapshot_block_public_access",
    "aws_ec2_image_block_public_access",
    "aws_emr_block_public_access_configuration",
    "aws_redshift_data_share",
    "aws_redshift_endpoint_authorization",
    "aws_transfer_access",
    "aws_transfer_user",
    "aws_datazone_policy_grant",
    "aws_quicksight_iam_policy_assignment",
    "aws_dms_replication_task_assessment_policy",
    "awscc_iam_",
];

/// Deleting one of these can open something, because it blocked something.
const GUARDS: [&str; 8] = [
    "block_public_access",
    "public_access_block",
    "boundary",
    "polic",
    "membership",
    "aws_organizations_",
    "aws_lakeformation_",
    "ownership_controls",
];

/// Attributes that share a resource without a policy document, and their harmless value.
const SHARING: [(&str, &str, &str); 9] = [
    ("aws_s3_bucket", "acl", "private"),
    ("aws_s3_bucket", "grant", ""),
    ("aws_s3_object", "acl", "private"),
    ("aws_ssm_document", "permissions", ""),
    ("aws_db_snapshot", "shared_accounts", ""),
    ("aws_db_cluster_snapshot", "shared_accounts", ""),
    ("aws_vpc_endpoint_service", "allowed_principals", ""),
    ("aws_transfer_user", "role", ""),
    ("aws_eks_cluster", "access_config", ""),
];

/// JSON in an attribute called "policy" that has nothing to do with access
const OTHER_POLICIES: [&str; 5] =
    ["lifecycle", "scaling", "retention", "data_protection", "replication"];

/// What AWS uses for an endpoint without a policy of its own
const ENDPOINT_DEFAULT: &str = r#"{"Version":"2012-10-17","Statement":[{"Sid":"DefaultFullAccess","Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}"#;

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
    /// Resource types whose changes do not look related to permissions, and how many
    pub ignored: BTreeMap<String, usize>,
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
    /// Will `attr` be known only after apply?
    ///
    /// Attributes nobody wrote also look unknown, because the provider fills them in. They do not count.
    /// If only a part is unknown, somebody wrote it, even if the configuration does not show it:
    /// Terraform leaves out `dynamic` blocks.
    fn pending(&self, attr: &str) -> bool {
        match &self.unknown[attr] {
            Value::Bool(true) => {
                self.config.is_null() || !self.config["expressions"][attr].is_null()
            }
            v => has_true(v),
        }
    }

    /// Does this resource decide the attribute? Attributes nobody wrote mirror what other resources did,
    /// as it was before the change: `inline_policy` of a role also shows its `aws_iam_role_policy`.
    fn decides(&self, attr: &str) -> bool {
        self.config.is_null()
            || !self.config["expressions"][attr].is_null()
            || (self.changed && self.before[attr] != self.after[attr])
    }

    /// The resource whose ARN this attribute is, if it is nothing else. Returns its address, and
    /// whether the index in it is certain: `aws_iam_policy.x.arn` and `aws_iam_policy.x["a"].arn` are,
    /// `aws_iam_policy.x[each.key].arn` is taken to have the index of this resource.
    fn arn_of(&self, attr: &str, kind: &str) -> Option<(String, bool)> {
        let refs: Vec<&str> = self.config["expressions"][attr]["references"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let (own_index, refs): (Vec<&str>, Vec<&str>) =
            refs.into_iter().partition(|r| ["count.index", "each.key", "each.value"].contains(r));
        // Terraform lists `x.y["a"].arn`, `x.y["a"]` and `x.y`, the longest first
        let whole = *refs.first()?;
        let target = whole.strip_suffix(".arn").or(whole.strip_suffix(".id")).unwrap_or(whole);
        let name = target.strip_prefix(kind)?.strip_prefix('.')?.split('[').next()?;
        let plain = format!("{kind}.{name}");
        if name.contains('.') || !refs.iter().all(|r| [whole, target, &plain].contains(r)) {
            return None;
        }
        if target == whole && own_index.is_empty() {
            return None;
        }
        let module = self.address.rfind(&format!("{}.", self.kind)).unwrap_or(0);
        let prefix = &self.address[..module];
        Some(match own_index.is_empty() {
            true => (format!("{prefix}{target}"), true),
            false => (format!("{prefix}{plain}{}", self.index()), false),
        })
    }

    /// `["a"]` of `aws_x.y["a"]`
    fn index(&self) -> &str {
        let last = self.address.rfind(&format!("{}.", self.kind)).unwrap_or(0);
        self.address[last..].find('[').map_or("", |i| &self.address[last + i..])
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
    for (attr, op, key) in LAMBDA {
        let x = match &v[attr] {
            Value::Bool(true) => "true".to_string(),
            Value::String(s) if !s.is_empty() => s.clone(),
            _ => continue,
        };
        cond.entry(op).or_insert(json!({}))[key] = json!(x);
    }
    let sid = v["statement_id"].as_str().unwrap_or_default();
    let stmt = json!({"Sid": sid, "Effect": "Allow", "Principal": who, "Action": v["action"],
        "Resource": "*", "Condition": cond});
    Some(json!({"Version": "2012-10-17", "Statement": [stmt]}).to_string())
}

const LAMBDA: [(&str, &str, &str); 6] = [
    ("source_arn", "ArnLike", "aws:SourceArn"),
    ("source_account", "StringEquals", "aws:SourceAccount"),
    ("principal_org_id", "StringEquals", "aws:PrincipalOrgID"),
    ("event_source_token", "StringEquals", "lambda:EventSourceToken"),
    ("function_url_auth_type", "StringEquals", "lambda:FunctionUrlAuthType"),
    ("invoked_via_function_url", "Bool", "lambda:InvokedViaFunctionUrl"),
];

/// Attributes of `aws_lambda_permission` that do not narrow it down
const LAMBDA_OTHER: [&str; 9] = [
    "principal",
    "action",
    "function_name",
    "qualifier",
    "statement_id",
    "statement_id_prefix",
    "id",
    "region",
    "timeouts",
];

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
    // new policies that were compared as part of the roles they are attached to
    let mut attached: BTreeSet<String> = BTreeSet::new();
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
        let place = |side: &Value, attr: &str| -> String {
            let alone = || format!("\t{}\t{attr}", r.address);
            let Some((_, what, keys)) = HOLDERS.iter().find(|h| h.0 == r.kind) else {
                return alone();
            };
            let mut out = what.to_string();
            for k in *keys {
                match &side[*k] {
                    Value::String(v) => out += &format!(" {v}"),
                    _ if r.unknown[*k] == true || *k == keys[0] => return alone(),
                    _ => {}
                }
            }
            if let Some(region) = side["region"].as_str() {
                out += &format!(" in {region}");
            }
            out + if attr == "assume_role_policy" { " (trust policy)" } else { "" }
        };
        // Each side goes to its own holder: moving a policy takes it from one role and gives it to another.
        let mut both = |attr: &str, old: Texts, new: Texts, more: &[&String]| {
            let (a, b) = (place(r.before, attr), place(r.after, attr));
            let (a, b) = match (r.before.is_null(), r.after.is_null()) {
                (true, _) => (b.clone(), b),
                (_, true) => (a.clone(), a),
                _ => (a, b),
            };
            let guardrail =
                r.kind == "aws_organizations_policy" || r.kind.starts_with("aws_vpc_endpoint");
            let sides = if a == b {
                vec![(a, old, new)]
            } else {
                vec![(a, old, Texts::new()), (b, Texts::new(), new)]
            };
            for (what, old, new) in sides {
                let g = groups.entry(format!("{what}\n{provider}")).or_default();
                if r.changed && old != new {
                    g.addresses.insert(r.address.clone());
                    g.addresses.extend(more.iter().map(|a| a.to_string()));
                }
                g.old.extend(old);
                g.new.extend(new);
                g.guardrail |= guardrail;
            }
        };
        let doc = |side: &Value, attr: &str| {
            let mut out = Texts::new();
            documents(&side[attr], "", &mut out);
            out
        };

        if r.kind == "aws_lambda_permission" {
            let text = |v| lambda_statement(v).map(|t| (String::new(), t)).into_iter().collect();
            if ["principal", "action"].iter().any(|a| r.pending(a)) {
                skip("known only after apply".into());
                both("", text(r.before), Texts::new(), &[]);
                continue;
            }
            both("", text(r.before), text(r.after), &[]);
            for (attr, ..) in LAMBDA {
                if r.pending(attr) {
                    skip(format!(
                        "{attr} is known only after apply; compared as if it was not set"
                    ));
                }
            }
            let known = |k: &str| LAMBDA_OTHER.contains(&k) || LAMBDA.iter().any(|l| l.0 == k);
            for (k, v) in r.after.as_object().into_iter().flatten() {
                if !known(k) && !v.is_null() {
                    skip(format!("this tool does not know its attribute {k}"));
                }
            }
            continue;
        }

        let attachment = ["role", "user", "group"]
            .iter()
            .any(|k| r.kind == format!("aws_iam_{k}_policy_attachment"));
        let arns: &[&str] = match r.kind.as_str() {
            "aws_iam_role" => &["managed_policy_arns", "permissions_boundary"],
            "aws_iam_user" => &["permissions_boundary"],
            _ if attachment => &["policy_arn"],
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
            if !r.decides(attr) {
                continue;
            }
            let short = |a: &str| a.rsplit('/').next().unwrap_or(a).to_string();
            let texts = |arns: &BTreeSet<String>| -> Texts {
                arns.iter().filter_map(|a| Some((short(a), content(a)?))).collect()
            };
            if r.pending(attr) {
                // `policy_arn = aws_iam_policy.app.arn` of a policy this plan creates. Not for lists:
                // the references do not show constants next to them.
                let single = r.arn_of(attr, "aws_iam_policy").filter(|_| *attr == "policy_arn");
                let source = single.and_then(|(address, certain)| {
                    let x = resources.iter().find(|x| x.address == address && !x.deleted)?;
                    Some((x, certain))
                });
                let found = source.filter(|(x, _)| !x.pending("policy"));
                match found.and_then(|(x, c)| Some((x, c, x.after["policy"].as_str()?))) {
                    Some((x, certain, text)) => {
                        let name = x.after["name"].as_str().unwrap_or_default();
                        let new = Texts::from([(name.to_string(), text.to_string())]);
                        both(attr, texts(&old), new, &[&x.address]);
                        if certain {
                            attached.insert(x.address.clone());
                        }
                    }
                    None => {
                        both(attr, texts(&old), Texts::new(), &[]);
                        skip(match r.after[*attr].is_array() || r.kind == "aws_iam_role" {
                            true => format!("{attr} is known only after apply"),
                            false => "attaches a policy that is known only after apply".into(),
                        });
                    }
                }
            } else {
                both(attr, texts(&old), texts(&new), &[]);
            }
            let moved = !r.before.is_null()
                && !r.after.is_null()
                && place(r.before, attr) != place(r.after, attr);
            // If the role itself goes away, so does everything a policy denied it. With two accounts we
            // cannot tell whose role it was.
            let from = place(r.before, attr);
            let holder_gone = providers < 2
                && from.split_once(' ').is_some_and(|(what, name)| {
                    let kind = format!("aws_iam_{what}");
                    let is = |x: &&Resource, side: &Value| x.kind == kind && side["name"] == name;
                    resources.iter().any(|x| x.deleted && is(&x, x.before))
                        && !resources.iter().any(|x| !x.after.is_null() && is(&x, x.after))
                });
            let differ = if moved { &old | &new } else { &old ^ &new };
            for arn in differ.iter().filter(|a| content(a).is_none()) {
                if new.contains(arn) {
                    skip(format!("attaches {arn}, whose content is not in the plan"));
                }
                if old.contains(arn) && !holder_gone && !(r.deleted && r.kind == "aws_iam_role") {
                    skip(format!("detaches {arn}, whose content is not in the plan"));
                }
            }
        }

        let guard = GUARDS.iter().any(|g| r.kind.contains(g));
        // The policy went away together with the thing it was on, or only access went away.
        if r.deleted && !guard {
            if arns.is_empty() && !GRANTS.iter().any(|g| r.kind.starts_with(g)) {
                *plan.ignored.entry(r.kind.clone()).or_default() += 1;
            }
            continue;
        }
        let mut seen = false;
        if r.kind.starts_with("aws_vpc_endpoint")
            && ["aws_vpc_endpoint", "aws_vpc_endpoint_policy"].contains(&&*r.kind)
        {
            // A new endpoint neither gives nor takes. For the others, `fill` below adds the default policy.
            if r.pending("policy") {
                skip("policy is known only after apply".into());
            } else if r.kind == "aws_vpc_endpoint_policy" || !r.before.is_null() {
                let new = if r.kind == "aws_vpc_endpoint_policy" || r.decides("policy") {
                    doc(r.after, "policy")
                } else {
                    Texts::new()
                };
                both("policy", doc(r.before, "policy"), new, &[]);
            }
            continue;
        }
        let keys: BTreeSet<&String> = [r.before, r.after, r.unknown]
            .into_iter()
            .filter_map(Value::as_object)
            .flat_map(|o| o.keys())
            .filter(|k| !k.starts_with("tags"))
            .collect();
        for attr in keys {
            if r.kind == "aws_iam_role"
                && attr == "inline_policy"
                && !r.decides(attr)
                && !r.pending(attr)
            {
                continue;
            }
            let policy_like = attr.contains("polic")
                && !attr.ends_with("_id")
                && !attr.contains("arn")
                && !OTHER_POLICIES.iter().any(|p| r.kind.contains(p) || attr.contains(p));
            let (old, new) = (doc(r.before, attr), doc(r.after, attr));
            if policy_like && r.pending(attr) {
                seen = true;
                skip(format!("{attr} is known only after apply"));
                both(attr, old, new, &[]);
                continue;
            }
            if old.is_empty() && new.is_empty() {
                let json =
                    |v: &Value| v.as_str().is_some_and(|s| s.trim_start().starts_with(['{', '[']));
                let differs = r.before[attr] != r.after[attr];
                if policy_like && differs && (json(&r.before[attr]) || json(&r.after[attr])) {
                    seen = true;
                    skip(format!("{attr} is not an IAM policy"));
                }
                continue;
            }
            seen = true;
            both(attr, old, new, &[]);
        }
        for (_, attr, harmless) in SHARING.iter().filter(|s| s.0 == r.kind) {
            let plain = |v: &Value| match v {
                Value::Null => true,
                Value::String(s) => s.is_empty() || s == harmless,
                Value::Array(a) => a.is_empty(),
                Value::Object(o) => o.is_empty(),
                _ => false,
            };
            let (old, new) = (&r.before[*attr], &r.after[*attr]);
            if r.pending(attr) || (old != new && !plain(new)) {
                seen = true;
                skip(format!("{attr} changes who can use it"));
            }
        }
        let cloud_control = r.kind.starts_with("awscc_")
            && ["polic", "permission", "grant"].iter().any(|p| r.kind.contains(p));
        let grant = cloud_control || GRANTS.iter().any(|g| r.kind.starts_with(g));
        let holder = ["aws_iam_role", "aws_iam_user", "aws_iam_group"].contains(&r.kind.as_str());
        if (seen && !r.kind.starts_with("awscc_iam_")) || holder || !arns.is_empty() {
            continue;
        }
        if grant {
            let what = [
                "policy_arn",
                "policy_arns",
                "managed_policy_arns",
                "principal",
                "principal_arn",
                "groups",
            ]
            .iter()
            .find(|k| !r.after[**k].is_null())
            .map_or(String::new(), |k| format!(": {k} = {}", r.after[*k]));
            let verb = if r.deleted { "removes" } else { "changes" };
            skip(format!("{verb} a grant or a guardrail this tool does not read{what}"));
        } else if r.changed {
            *plan.ignored.entry(r.kind.clone()).or_default() += 1;
        }
    }
    let alone = |g: &Group| g.old.is_empty() && g.addresses.iter().all(|a| attached.contains(a));
    groups.retain(|k, g| !(k.starts_with("policy ") && alone(g)));

    for (key, mut g) in groups {
        if key.starts_with("VPC endpoint")
            || (g.guardrail && g.addresses.iter().any(|a| a.contains("aws_vpc_endpoint")))
        {
            // without a policy of its own, an endpoint lets everything through
            for side in [&mut g.old, &mut g.new].into_iter().filter(|s| s.is_empty()) {
                side.insert((String::new(), ENDPOINT_DEFAULT.to_string()));
            }
        }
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
