//! Runs the real binary on policy files.

use std::path::PathBuf;
use std::process::Command;

struct Out {
    code: i32,
    text: String,
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mantis-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_iam-mantis")).args(args).output().unwrap();
    let text =
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    Out { code: o.status.code().unwrap(), text }
}

fn policy(stmts: &str) -> String {
    format!(r#"{{"Version":"2012-10-17","Statement":[{stmts}]}}"#)
}

fn diff(name: &str, old: &str, new: &str) -> Out {
    let d = dir(name);
    let (a, b) = (d.join("old.json"), d.join("new.json"));
    std::fs::write(&a, policy(old)).unwrap();
    std::fs::write(&b, policy(new)).unwrap();
    run(&["diff", a.to_str().unwrap(), b.to_str().unwrap()])
}

#[test]
fn rewriting_without_change_is_equal() {
    let o = diff(
        "same",
        r#"{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::a/*"}"#,
        r#"{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::a/*"},
           {"Effect":"Allow","Action":"S3:getobject","Resource":["arn:aws:s3:::a/*","arn:aws:s3:::a/b/*"]}"#,
    );
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn not_action_deny_hole_is_found() {
    // taking one action out of a Deny uncovers the broad Allow under it
    let allow = r#"{"Effect":"Allow","Action":"*","Resource":"*"},"#;
    let o = diff(
        "hole",
        &format!(r#"{allow}{{"Effect":"Deny","NotAction":["ec2:Describe*"],"Resource":"*"}}"#),
        &format!(
            r#"{allow}{{"Effect":"Deny","NotAction":["ec2:Describe*","iam:PassRole"],"Resource":"*"}}"#
        ),
    );
    assert_eq!(o.code, 1);
    assert!(o.text.contains("iam:PassRole") && o.text.contains("denied by old"), "{}", o.text);
    assert!(o.text.contains("New access: 1 action "), "{}", o.text);
}

#[test]
fn slash_inside_log_group_name_is_a_real_request() {
    let o = diff(
        "logs",
        r#"{"Effect":"Allow","Action":"logs:GetLogEvents","Resource":"arn:aws:logs:*:*:log-group:/aws/a/*:log-stream:*"}"#,
        r#"{"Effect":"Allow","Action":"logs:GetLogEvents","Resource":"arn:aws:logs:*:*:log-group:/aws/*:log-stream:*"}"#,
    );
    assert!(o.text.contains("● New access"), "{}", o.text);
}

#[test]
fn log_group_arn_with_trailing_star_is_a_real_request() {
    let o = diff(
        "logs-star",
        r#"{"Effect":"Allow","Action":"logs:StartQuery","Resource":"arn:aws:logs:*:*:log-group:a:*"}"#,
        r#"{"Effect":"Allow","Action":"logs:StartQuery","Resource":"arn:aws:logs:*:*:log-group:*:*"}"#,
    );
    assert!(o.text.contains("● New access"), "{}", o.text);
}

#[test]
fn what_cannot_be_judged_is_refused() {
    let p = r#"{"Effect":"Allow","NotPrincipal":"*","Action":"s3:GetObject","Resource":"*"}"#;
    assert_eq!(diff("principal", p, p).code, 2);
    let p = r#"{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringMatches":{"a":"b"}}}"#;
    assert_eq!(diff("op", p, p).code, 2);
}

#[test]
fn limits_apply_to_both_sides() {
    let d = dir("with");
    let w = |n: &str, s: &str| {
        let p = d.join(n);
        std::fs::write(&p, policy(s)).unwrap();
        p.to_str().unwrap().to_string()
    };
    let old = w("old.json", r#"{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}"#);
    let new = w(
        "new.json",
        r#"{"Effect":"Allow","Action":["s3:GetObject","iam:CreateUser"],"Resource":"*"}"#,
    );
    let scp = w("scp.json", r#"{"Effect":"Allow","Action":"s3:*","Resource":"*"}"#);
    assert_eq!(run(&["diff", &old, &new]).code, 1);
    assert_eq!(run(&["diff", &old, &new, "--with", &scp]).code, 0);
}

// Real plans, made from tests/data/plan-source.tf (aws provider 6.75.0).
#[test]
fn plan_shows_what_an_update_opens() {
    let o = run(&["plan", "tests/data/plan-update.json"]);
    assert_eq!(o.code, 1);
    assert!(o.text.contains("s3:DeleteObject"), "{}", o.text);
}

#[test]
fn plan_never_hides_what_it_cannot_judge() {
    let o = run(&["plan", "tests/data/plan-create.json"]);
    for a in ["aws_iam_role.app", "aws_iam_role_policy.dyn", "aws_iam_role_policy_attachment.ro"] {
        assert!(o.text.contains(&format!("  {a}: ")), "{a} missing\n{}", o.text);
    }
}

#[test]
fn check_finds_the_wildcard_hole() {
    let d = dir("check");
    let (p, c) = (d.join("p.json"), d.join("c.json"));
    let secret = "arn:aws:secretsmanager:*:*:secret:prod/*";
    std::fs::write(
        &p,
        policy(&format!(
            r#"{{"Effect":"Allow","Action":"secretsmanager:*Value","Resource":"*"}},
           {{"Effect":"Deny","Action":"secretsmanager:*","Resource":"{secret}"}}"#
        )),
    )
    .unwrap();
    let claim = |r: &str| {
        let s = format!(
            r#"{{"Effect":"Deny","Action":"secretsmanager:GetSecretValue","Resource":"{r}"}}"#
        );
        std::fs::write(&c, policy(&s)).unwrap();
        run(&["check", p.to_str().unwrap(), "--forbid", c.to_str().unwrap()]).code
    };
    assert_eq!(claim(secret), 0);
    assert_eq!(claim("*"), 1);
}

const ALLOW_GET: &str = r#""Effect":"Allow","Action":"s3:GetObject""#;

fn plan(name: &str, kind: &str, change: &str) -> Out {
    let p = dir(name).join("plan.json");
    std::fs::write(&p, format!(
        r#"{{"resource_changes":[{{"address":"x.y","mode":"managed","type":"{kind}","name":"y","change":{change}}}]}}"#
    )).unwrap();
    run(&["plan", p.to_str().unwrap()])
}

fn doc(stmt: &str) -> String {
    policy(stmt).replace('"', "\\\"")
}

const DENY: &str = r#"{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}"#;

#[test]
fn removing_a_deny_is_reported() {
    let other = r#"{"Effect":"Deny","Action":"sqs:DeleteQueue","Resource":"*"}"#;
    let o = diff("lift", DENY, other);
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(o.text.contains("Deny removed") && o.text.contains("s3:DeleteBucket"), "{}", o.text);
    // an action already shown as new access is not repeated
    let all = r#"{"Effect":"Allow","Action":"s3:*","Resource":"*"}"#;
    let o = diff("lift2", &format!("{all},{DENY}"), all);
    assert!(o.code == 1 && !o.text.contains("Deny removed"), "{}", o.text);

    let gone = format!(
        r#"{{"actions":["delete"],"before":{{"role":"r","policy":"{}"}},"after":null,"after_unknown":{{}}}}"#,
        doc(DENY)
    );
    assert_eq!(plan("lift3", "aws_iam_role_policy", &gone).code, 1);
}

#[test]
fn moving_a_policy_to_another_role_is_new_access() {
    let p = doc(r#"{"Effect":"Allow","Action":"s3:*","Resource":"*"}"#);
    let o = plan(
        "move",
        "aws_iam_role_policy",
        &format!(
            r#"{{"actions":["delete","create"],"before":{{"role":"a","policy":"{p}"}},"after":{{"role":"admin","policy":"{p}"}},"after_unknown":{{}}}}"#
        ),
    );
    assert_eq!(o.code, 1, "{}", o.text);
}

#[test]
fn plan_lists_every_kind_of_grant_it_cannot_judge() {
    for (kind, attrs) in [
        (
            "aws_iam_role_policy_attachments_exclusive",
            r#""policy_arns":["arn:aws:iam::aws:policy/AdministratorAccess"]"#,
        ),
        ("aws_iam_user_group_membership", r#""groups":["admins"]"#),
        ("aws_ssoadmin_permissions_boundary_attachment", r#""permission_set_arn":"x""#),
        ("aws_eks_access_policy_association", r#""policy_arn":"x""#),
    ] {
        let o = plan(
            "grants",
            kind,
            &format!(
                r#"{{"actions":["create"],"before":null,"after":{{{attrs}}},"after_unknown":{{}}}}"#
            ),
        );
        assert_eq!(o.code, 2, "{kind}\n{}", o.text);
    }
    // a policy inside an attribute of another resource
    let o = plan(
        "kms",
        "aws_kms_key",
        &format!(
            r#"{{"actions":["update"],"before":{{"policy":"{}"}},"after":{{"policy":"{}"}},"after_unknown":{{}}}}"#,
            doc(DENY),
            doc(r#"{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}"#)
        ),
    );
    assert_eq!(o.code, 2, "{}", o.text);
    // the trust policy of a new role is known only after apply
    let o = plan(
        "trust",
        "aws_iam_role",
        r#"{"actions":["create"],"before":null,"after":{"name":"r"},"after_unknown":{"assume_role_policy":true}}"#,
    );
    assert_eq!(o.code, 2, "{}", o.text);
    // changes unrelated to permissions stay quiet
    let o = plan(
        "quiet",
        "aws_iam_role",
        r#"{"actions":["update"],"before":{"tags":{"a":"1"}},"after":{"tags":{"a":"2"}},"after_unknown":{}}"#,
    );
    assert_eq!(o.code, 0, "{}", o.text);
    let o = plan(
        "quiet2",
        "aws_autoscaling_policy",
        r#"{"actions":["create"],"before":null,"after":{"name":"x"},"after_unknown":{"arn":true}}"#,
    );
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn china_partition_is_understood() {
    let o =
        diff("cn", DENY, &format!(r#"{DENY},{{{ALLOW_GET},"Resource":"arn:aws-cn:s3:::b/*"}}"#));
    assert!(o.code == 1 && o.text.contains("arn:aws-cn:s3:::b/x"), "{}", o.text);
}

#[test]
fn condition_on_a_key_that_is_also_a_variable() {
    let abac = format!(
        r#"{{{ALLOW_GET},"Resource":"arn:aws:s3:::b/${{aws:PrincipalTag/team}}/*","Condition":{{"StringEquals":{{"aws:PrincipalTag/team":"red"}}}}}}"#
    );
    let o = diff("abac", DENY, &format!("{DENY},{abac}"));
    assert!(o.code == 1 && o.text.contains("arn:aws:s3:::b/red/"), "{}", o.text);

    let home = format!(r#"{{{ALLOW_GET},"Resource":"arn:aws:s3:::home/${{aws:username}}/*"}}"#);
    let bob = r#"{"Effect":"Allow","Action":"ec2:TerminateInstances","Resource":"*","Condition":{"StringEquals":{"aws:username":"bob"}}}"#;
    assert_eq!(diff("bob", &home, &format!("{home},{bob}")).code, 1);
    // equal policies must come out as equal even with variables
    let more = format!(r#"{{{ALLOW_GET},"Resource":["arn:aws:s3:::home/${{aws:username}}/*"]}}"#);
    assert_eq!(diff("same-var", &home, &more).code, 0);
}

#[test]
fn variable_value_that_matters_is_never_called_safe() {
    // opens only when aws:username is bob: must not be called safe
    let new = format!(
        r#"{{{ALLOW_GET},"Resource":"arn:aws:s3:::home/${{aws:username}}/*"}},
           {{"Effect":"Deny","Action":"s3:*","NotResource":"arn:aws:s3:::home/bob/*"}}"#
    );
    let old = r#"{"Effect":"Deny","Action":"s3:*","NotResource":"arn:aws:s3:::home/bob/*"}"#;
    assert_ne!(diff("bobhome", old, &new).code, 0);
}

#[test]
fn default_value_of_a_variable_counts() {
    let p = |d: &str| {
        format!(r#"{{{ALLOW_GET},"Resource":"arn:aws:s3:::${{aws:PrincipalTag/team, '{d}'}}/*"}}"#)
    };
    let o = diff("default", &p("public"), &p("secrets"));
    assert!(o.code == 1 && o.text.contains("arn:aws:s3:::secrets/x"), "{}", o.text);
}

#[test]
fn empty_string_and_ip_range_edges() {
    let list = |c: &str| {
        format!(r#"{{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*","Condition":{c}}}"#)
    };
    assert_eq!(
        diff("empty", DENY, &format!("{DENY},{}", list(r#"{"StringEquals":{"s3:prefix":""}}"#)))
            .code,
        1
    );
    let ip = |n: &str| list(&format!(r#"{{"IpAddress":{{"aws:SourceIp":"{n}"}}}}"#));
    let o = diff("ip", &ip("52.0.0.0/9"), &ip("52.0.0.0/8"));
    assert!(o.code == 1 && o.text.contains("52.128.0.0"), "{}", o.text);
    // aws:SourceIp is never a private address, but it can be missing
    assert_eq!(diff("ip-private", &ip("52.0.0.0/8"), &ip("10.0.0.0/8")).code, 0);
    let or_missing = ip("52.0.0.0/8").replace("IpAddress", "IpAddressIfExists");
    assert_eq!(diff("ip-missing", &ip("52.0.0.0/8"), &or_missing).code, 1);
}

#[test]
fn unclear_not_resource_rule_is_never_called_safe() {
    // Roles have no aws:username. The AWS docs contradict each other on what this Deny does then.
    let deny =
        r#"{"Effect":"Deny","Action":"s3:*","NotResource":"arn:aws:s3:::home/${aws:username}/*"}"#;
    let new = format!(r#"{deny},{{{ALLOW_GET},"Resource":"arn:aws:s3:::prod/*"}}"#);
    let o = diff("unclear", deny, &new);
    assert!(o.code == 2 && o.text.contains("Undecided"), "{}", o.text);
}

#[test]
fn tag_names_do_not_decide_value_format() {
    for tag in ["learn", "account"] {
        let new = format!(
            r#"{DENY},{{{ALLOW_GET},"Resource":"*","Condition":{{"StringEquals":{{"aws:PrincipalTag/{tag}":"yes"}}}}}}"#
        );
        assert_eq!(diff("tagname", DENY, &new).code, 1, "{tag}");
    }
}

#[test]
fn empty_value_is_a_possible_request() {
    let p = |v: &str| {
        format!(
            r#"{{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*","Condition":{{"StringLike":{{"s3:prefix":"{v}"}}}}}}"#
        )
    };
    assert_eq!(diff("emptyvalue", &p("?*"), &p("*")).code, 1);
}

#[test]
fn boundary_still_blocks_a_lifted_deny() {
    let d = dir("boundary");
    let w = |n: &str, s: &str| {
        let p = d.join(n);
        std::fs::write(&p, policy(s)).unwrap();
        p.to_str().unwrap().to_string()
    };
    let get = format!(r#"{{{ALLOW_GET},"Resource":"*"}}"#);
    let old = w(
        "old.json",
        &format!(r#"{get},{{"Effect":"Deny","Action":"iam:CreateUser","Resource":"*"}}"#),
    );
    let new = w("new.json", &get);
    assert_eq!(run(&["diff", &old, &new, "--with", &w("b.json", &get)]).code, 0);
    let o = run(&["diff", &old, &new]);
    assert!(o.code == 1 && !o.text.contains("AWS adds later"), "{}", o.text);
}

#[test]
fn plan_lists_unknown_documents_and_public_grants() {
    for (kind, change) in [
        (
            "aws_cloudwatch_log_resource_policy",
            r#"{"actions":["create"],"before":null,"after":{},"after_unknown":{"policy_document":true}}"#,
        ),
        (
            "aws_opensearch_domain_policy",
            r#"{"actions":["create"],"before":null,"after":{},"after_unknown":{"access_policies":true}}"#,
        ),
        (
            "aws_cognito_identity_pool_roles_attachment",
            r#"{"actions":["create"],"before":null,"after":{"roles":{"unauthenticated":"x"}},"after_unknown":{}}"#,
        ),
        (
            "aws_lambda_function_url",
            r#"{"actions":["create"],"before":null,"after":{"authorization_type":"NONE"},"after_unknown":{}}"#,
        ),
    ] {
        assert_eq!(plan("unknown-docs", kind, change).code, 2, "{kind}");
    }
    let o = plan(
        "ignored",
        "aws_instance",
        r#"{"actions":["create"],"before":null,"after":{},"after_unknown":{"id":true}}"#,
    );
    assert!(o.code == 0 && o.text.contains("1 other resource change did not"), "{}", o.text);
}

const GITHUB: &str = r#""Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity""#;

fn github(sub: &str) -> String {
    format!(
        r#"{{"Effect":"Allow",{GITHUB},"Condition":{{"StringLike":{{"token.actions.githubusercontent.com:sub":"{sub}"}}}}}}"#
    )
}

fn diff_forbid(name: &str, old: &str, new: &str, rule: &str) -> Out {
    let d = dir(name);
    let (a, b) = (d.join("old.json"), d.join("new.json"));
    std::fs::write(&a, policy(old)).unwrap();
    std::fs::write(&b, policy(new)).unwrap();
    run(&["diff", a.to_str().unwrap(), b.to_str().unwrap(), "--forbid", rule])
}

#[test]
fn trust_policy_open_to_every_github_repository() {
    let mine = github("repo:acme/app:*");
    let o = diff_forbid("gh-all", &mine, &github("repo:*"), "public");
    assert!(o.code == 1 && o.text.contains("repo:someone-else/"), "{}", o.text);
    let none = format!(r#"{{"Effect":"Allow",{GITHUB}}}"#);
    let o = diff_forbid("gh-none", &mine, &none, "public");
    assert!(o.code == 1 && o.text.contains("any-github-repository"), "{}", o.text);
    // wider, but still within the organization: new access, not public
    let o = diff_forbid("gh-org", &mine, &github("repo:acme/*"), "public");
    assert!(o.code == 0 && o.text.contains("New access"), "{}", o.text);
}

#[test]
fn bucket_policy_open_to_strangers() {
    let get = |who: &str, cond: &str| {
        format!(
            r#"{{"Effect":"Allow","Principal":{who},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"{cond}}}"#
        )
    };
    let one = get(r#"{"AWS":"123456789012"}"#, "");
    let public = get("\"*\"", "");
    let o = diff_forbid("b-public", &one, &public, "public");
    assert!(o.code == 1 && o.text.contains("anyone, without signing in"), "{}", o.text);
    for cond in [
        r#"{"StringEquals":{"aws:PrincipalOrgID":"o-mine"}}"#,
        r#"{"StringEquals":{"aws:SourceVpc":"vpc-1"}}"#,
        r#"{"StringEquals":{"aws:PrincipalAccount":"210987654321"}}"#,
        r#"{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::210987654321:role/*"}}"#,
        r#"{"IpAddress":{"aws:SourceIp":"198.51.100.0/24"}}"#,
        r#"{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-mine/*"}}"#,
        r#"{"StringEquals":{"aws:SourceAccount":"210987654321"}}"#,
    ] {
        let limited = get("\"*\"", &format!(r#","Condition":{cond}"#));
        let o = diff_forbid("b-limited", &one, &limited, "public");
        assert_eq!(o.code, 0, "{cond}\n{}", o.text);
        assert!(o.text.contains("New access"), "{cond}\n{}", o.text);
    }
}

#[test]
fn principal_and_its_keys_agree() {
    let who = |p: &str, cond: &str| {
        format!(
            r#"{{"Effect":"Allow","Principal":{{"AWS":"{p}"}},"Action":"sts:AssumeRole"{cond}}}"#
        )
    };
    let account = who("arn:aws:iam::210987654321:root", "");
    // the same thing in other words
    let same = who("*", r#","Condition":{"StringEquals":{"aws:PrincipalAccount":"210987654321"}}"#);
    assert_eq!(diff("p-same", &account, &same).code, 0);
    assert_eq!(diff("p-same2", &same, &account).code, 0);
    let one = who("arn:aws:iam::210987654321:role/a", "");
    assert_eq!(diff("p-less", &account, &one).code, 0);
    let o = diff("p-more", &one, &account);
    assert!(o.code == 1 && o.text.contains("210987654321:role/any"), "{}", o.text);
    // a role session is not told apart from its role: say so instead of guessing
    let session = who("arn:aws:sts::210987654321:assumed-role/a/s", "");
    let role = who(
        "*",
        r#","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::210987654321:role/a"}}"#,
    );
    assert_ne!(diff("p-session", &role, &session).code, 0);
}

#[test]
fn identity_and_resource_policies_do_not_mix() {
    let bucket = r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}"#;
    let o = diff("mix", DENY, bucket);
    assert!(o.code == 2 && o.text.contains("separately"), "{}", o.text);
}

#[test]
fn built_in_rules() {
    let allow =
        |a: &str, r: &str| format!(r#"{{"Effect":"Allow","Action":"{a}","Resource":"{r}"}}"#);
    for (rule, action, resource, code) in [
        ("secrets", "secretsmanager:Get*", "*", 1),
        ("secrets", "secretsmanager:Describe*", "*", 0),
        ("secrets", "ssm:GetParameters", "*", 1),
        ("escalation", "iam:AttachRolePolicy", "*", 1),
        ("escalation", "iam:PassRole", "*", 1),
        ("escalation", "iam:PassRole", "arn:aws:iam::123456789012:role/app-*", 0),
        ("escalation", "iam:GetRole", "*", 0),
        ("data-read", "s3:GetObject", "*", 1),
        ("data-read", "s3:PutObject", "*", 0),
        ("public", "s3:*", "*", 0),
    ] {
        let o = diff_forbid("built-in", DENY, &format!("{DENY},{}", allow(action, resource)), rule);
        assert_eq!(o.code, code, "{rule} {action} {resource}\n{}", o.text);
    }
}

// examples/terraform/plan.json is a real plan, see make-plan.sh there.
#[test]
fn example_plan() {
    let o = run(&["plan", "examples/terraform/plan.json"]);
    assert_eq!(o.code, 1);
    let section = |start: &str| {
        let from = o.text.find(start).unwrap_or_else(|| panic!("{start} missing\n{}", o.text));
        o.text[from..].split("\n\n").next().unwrap().to_string()
    };
    // renaming the resource opens nothing for the role, only the new policy does
    let worker = section("aws_iam_policy.metrics, aws_iam_role_policy.queue_worker");
    assert!(worker.contains("New access: 1 action "), "{}", o.text);
    assert!(!o.text.contains("sqs:"), "{}", o.text);
    assert!(o.text.contains("attachment.audit: attaches arn:aws:iam::aws:policy/ReadOnlyAccess"));
    assert!(o.text.contains("s3:DeleteObject"));

    let o = run(&["plan", "examples/terraform/plan.json", "--forbid", "public"]);
    assert!(o.code == 1 && o.text.contains("aws_iam_role.deploy"), "{}", o.text);
    let o = run(&["plan", "examples/terraform/plan.json", "--forbid", "secrets"]);
    assert_eq!(o.code, 2, "ReadOnlyAccess could not be read\n{}", o.text);
}

#[test]
fn two_accounts_in_one_plan_stay_apart() {
    let p = |stmt: &str| format!(r#"{{"role":"app","policy":"{}"}}"#, doc(stmt));
    let allow = r#"{"Effect":"Allow","Action":"s3:*","Resource":"*"}"#;
    let text = |second: &str| {
        format!(
            r#"{{"configuration":{{"provider_config":{{"aws":{{"name":"aws"}},"aws.prod":{{"name":"aws","alias":"prod"}}}},
            "root_module":{{"resources":[
              {{"type":"aws_iam_role_policy","name":"dev","provider_config_key":"aws"}},
              {{"type":"aws_iam_role_policy","name":"prod","provider_config_key":"{second}"}}]}}}},
            "resource_changes":[
              {{"address":"aws_iam_role_policy.dev","type":"aws_iam_role_policy","name":"dev",
                "change":{{"actions":["no-op"],"before":{0},"after":{0},"after_unknown":{{}}}}}},
              {{"address":"aws_iam_role_policy.prod","type":"aws_iam_role_policy","name":"prod",
                "change":{{"actions":["create"],"before":null,"after":{0},"after_unknown":{{}}}}}}]}}"#,
            p(allow)
        )
    };
    let file = dir("accounts").join("plan.json");
    std::fs::write(&file, text("aws.prod")).unwrap();
    assert_eq!(run(&["plan", file.to_str().unwrap()]).code, 1);
    // one account: the role can do all of this already
    std::fs::write(&file, text("aws")).unwrap();
    assert_eq!(run(&["plan", file.to_str().unwrap()]).code, 0);
}

#[test]
fn a_document_we_cannot_read_does_not_hide_the_others() {
    let bad = doc(r#"{"Effect":"Allow","NotPrincipal":"*","Action":"s3:*","Resource":"*"}"#);
    let good = doc(r#"{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}"#);
    let file = dir("bad").join("plan.json");
    let change = |addr: &str, kind: &str, p: &str| {
        format!(
            r#"{{"address":"{addr}","type":"{kind}","change":{{"actions":["create"],"before":null,"after":{{"policy":"{p}"}},"after_unknown":{{}}}}}}"#
        )
    };
    let all =
        [change("a.bad", "aws_sns_topic_policy", &bad), change("b.good", "aws_iam_policy", &good)];
    std::fs::write(&file, format!(r#"{{"resource_changes":[{}]}}"#, all.join(","))).unwrap();
    let o = run(&["plan", file.to_str().unwrap()]);
    assert!(
        o.code == 1 && o.text.contains("a.bad: cannot read") && o.text.contains("s3:GetObject")
    );
}

#[test]
fn output_cannot_be_spoofed_by_a_policy() {
    // A Sid from a pull request ends up in a terminal and in a comment.
    let new = r#"{"Sid":"x`](http://evil) \u001b[2J\n# Safe","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}"#;
    let d = dir("spoof");
    let (a, b) = (d.join("old.json"), d.join("new.json"));
    std::fs::write(&a, policy(DENY)).unwrap();
    std::fs::write(&b, policy(&format!("{DENY},{new}"))).unwrap();
    let args = ["diff", a.to_str().unwrap(), b.to_str().unwrap(), "--format"];
    let text = run(&[&args[..], &["text"]].concat()).text;
    assert!(!text.contains('\u{1b}') && !text.contains("\n# Safe"), "{text}");
    let md = run(&[&args[..], &["markdown"]].concat()).text;
    assert!(!md.contains("x`]") && !md.contains("\n# Safe"), "{md}");
}

#[test]
fn json_output_and_standard_input() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_iam-mantis"))
        .args(["plan", "-", "--format", "json"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let plan = std::fs::read("examples/terraform/plan.json").unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), &plan).unwrap();
    let o = child.wait_with_output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["exit_code"], 1);
    assert_eq!(o.status.code(), Some(1));
    let all = v["results"].as_array().unwrap();
    let deploy = all.iter().find(|r| r["addresses"][0] == "aws_iam_role.deploy").unwrap();
    assert_eq!(deploy["findings"][0]["example"]["action"], "sts:AssumeRoleWithWebIdentity");
    assert_eq!(v["not_checked"][0]["address"], "aws_iam_role_policy_attachment.audit");
}

#[test]
fn mistakes_on_the_command_line_are_explained() {
    for (args, want) in [
        (&["check", "examples/terraform/plan.json"][..], "--forbid"),
        (&["check", "Cargo.toml", "--forbid", "secret"], "not one of secrets"),
        (&["diff", "a.json"], "wrong number"),
        (&["dif", "a", "b"], "unknown command"),
        (&["diff", "a", "b", "--json"], "unknown option --json"),
        (&["diff", "no-such-file", "b"], "no-such-file"),
        (&["plan", "examples/terraform/main.tf"], "not JSON"),
        (&[], "Usage"),
    ] {
        let o = run(args);
        assert!(o.code == 2 && o.text.contains(want), "{args:?}: {}", o.text);
    }
    assert_eq!(run(&["--version"]).code, 0);
    assert!(run(&["check", "--help"]).text.contains("escalation"));
}

#[test]
fn attaching_aws_managed_policies() {
    let attach = |name: &str| {
        format!(
            r#"{{"actions":["create"],"before":null,"after":{{"role":"r","policy_arn":"arn:aws:iam::aws:policy/{name}"}},"after_unknown":{{}}}}"#
        )
    };
    let kind = "aws_iam_role_policy_attachment";
    let o = plan("managed-admin", kind, &attach("AdministratorAccess"));
    assert!(o.code == 1 && o.text.contains("AdministratorAccess:#1"), "{}", o.text);
    assert_eq!(plan("managed", kind, &attach("job-function/Queue")).code, 2);

    let d = dir("managed");
    let doc = policy(r#"{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}"#);
    std::fs::write(d.join("Queue"), format!(r#"{{"PolicyVersion":{{"Document":{doc}}}}}"#))
        .unwrap();
    let (file, folder) = (d.join("plan.json"), d.to_str().unwrap());
    let o = run(&["plan", file.to_str().unwrap(), "--managed", folder]);
    assert!(o.code == 1 && o.text.contains("sqs:SendMessage"), "{}", o.text);
    // the name comes from the plan: it must not reach other files
    std::fs::write(d.join("secret.json"), &doc).unwrap();
    assert_eq!(plan("managed", kind, &attach("..%2fsecret")).code, 2);
}

#[test]
fn a_removed_deny_only_counts_when_it_is_forbidden() {
    let both = format!(
        r#"{DENY},{{"Effect":"Deny","Action":"secretsmanager:GetSecretValue","Resource":"*"}}"#
    );
    assert_eq!(diff_forbid("lift-rule", &both, DENY, "secrets").code, 1);
    let other = r#"{"Effect":"Deny","Action":"sqs:DeleteQueue","Resource":"*"}"#;
    let o = diff_forbid("lift-rule2", &format!("{DENY},{other}"), DENY, "secrets");
    assert!(o.code == 0 && o.text.contains("nothing forbidden"), "{}", o.text);
}

/// A plan with one resource change per (address, change)
fn plan_of(name: &str, changes: &[(&str, &str)], config: &str, more: &[&str]) -> Out {
    let list: Vec<String> = changes
        .iter()
        .map(|(address, change)| {
            let last = address.rsplit("module.").next().unwrap();
            let kind = last.split('.').find(|p| p.contains('_')).unwrap();
            format!(
                r#"{{"address":"{address}","mode":"managed","type":"{kind}","change":{change}}}"#
            )
        })
        .collect();
    let p = dir(name).join("plan.json");
    let text = format!(
        r#"{{"resource_changes":[{}],"configuration":{{"root_module":{{"resources":[{config}]}}}}}}"#,
        list.join(",")
    );
    std::fs::write(&p, text).unwrap();
    run(&[&["plan", p.to_str().unwrap()], more].concat())
}

fn create(after: &str, unknown: &str) -> String {
    format!(
        r#"{{"actions":["create"],"before":null,"after":{{{after}}},"after_unknown":{{{unknown}}}}}"#
    )
}

fn delete(before: &str) -> String {
    format!(r#"{{"actions":["delete"],"before":{{{before}}},"after":null,"after_unknown":{{}}}}"#)
}

fn update(before: &str, after: &str) -> String {
    format!(
        r#"{{"actions":["update"],"before":{{{before}}},"after":{{{after}}},"after_unknown":{{}}}}"#
    )
}

#[test]
fn callers_in_other_partitions() {
    let trust = |p: &str| {
        format!(r#"{{"Effect":"Allow","Principal":{{"AWS":"{p}"}},"Action":"sts:AssumeRole"}}"#)
    };
    let one = trust("arn:aws-cn:iam::111111111111:root");
    let two = format!("{one},{}", trust("arn:aws-cn:iam::999999999999:root"));
    let o = diff("cn-trust", &one, &two);
    assert!(o.code == 1 && o.text.contains("arn:aws-cn:iam::999999999999"), "{}", o.text);
    let anyone = r#"{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws-cn:iam::*:role/*"}}}"#;
    assert_eq!(diff_forbid("cn-public", &one, anyone, "public").code, 1);
}

#[test]
fn attachments_known_only_after_apply() {
    let all = doc(r#"{"Effect":"Allow","Action":"s3:*","Resource":"*"}"#);
    let policy = format!(r#""name":"app","policy":"{all}""#);
    let new_policy = create(&policy, r#""arn":true"#);
    let refer = |attr: &str, kind: &str, refs: &str| {
        format!(
            r#"{{"mode":"managed","type":"{kind}","name":"x","expressions":{{"{attr}":{{"references":[{refs}]}}}}}}"#
        )
    };
    let one = r#""aws_iam_policy.app.arn","aws_iam_policy.app""#;
    let attach = "aws_iam_role_policy_attachment.x";
    let to_role = create(r#""role":"other""#, r#""policy_arn":true"#);

    // the content is in the plan: judged as part of the role, and only once
    let config = refer("policy_arn", "aws_iam_role_policy_attachment", one);
    let changes = [("aws_iam_policy.app", &*new_policy), (attach, &*to_role)];
    let o = plan_of("att", &changes, &config, &[]);
    assert!(o.code == 1 && o.text.contains("role other"), "{}", o.text);
    assert_eq!(o.text.matches("New access").count(), 1, "{}", o.text);

    // the policy resource was only renamed, but the role is new to it
    let old = delete(&format!(r#"{policy},"arn":"arn:aws:iam::123456789012:policy/app""#));
    let changes =
        [("aws_iam_policy.old", &*old), ("aws_iam_policy.app", &*new_policy), (attach, &*to_role)];
    let o = plan_of("att-renamed", &changes, &config, &[]);
    assert!(o.code == 1 && o.text.contains("role other"), "{}", o.text);

    // a list may hold more than the references show
    let config = refer("managed_policy_arns", "aws_iam_role", one);
    let role = create(r#""name":"r""#, r#""managed_policy_arns":true"#);
    let changes = [("aws_iam_policy.app", &*new_policy), ("aws_iam_role.x", &*role)];
    let o = plan_of("att-list", &changes, &config, &["--forbid", "escalation"]);
    assert!(o.code == 2 && o.text.contains("managed_policy_arns is known only"), "{}", o.text);

    // more than one source
    let config = refer(
        "policy_arn",
        "aws_iam_role_policy_attachment",
        &format!(r#"{one},"aws_iam_policy.b.arn","aws_iam_policy.b""#),
    );
    let changes = [("aws_iam_policy.app", &*new_policy), (attach, &*to_role)];
    assert!(plan_of("att-two", &changes, &config, &[]).text.contains("check by hand"));

    // the Deny that was attached before is lost
    let guard = doc(DENY);
    let arn = "arn:aws:iam::123456789012:policy/guard";
    let same = format!(r#"{{"name":"guard","arn":"{arn}","policy":"{guard}"}}"#);
    let same =
        format!(r#"{{"actions":["no-op"],"before":{same},"after":{same},"after_unknown":{{}}}}"#);
    let swap = format!(
        r#"{{"actions":["delete","create"],"before":{{"role":"r","policy_arn":"{arn}"}},"after":{{"role":"r"}},"after_unknown":{{"policy_arn":true}}}}"#
    );
    let config = refer("policy_arn", "aws_iam_role_policy_attachment", one);
    let quiet = create(
        &format!(
            r#""name":"app","policy":"{}""#,
            doc(r#"{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}"#)
        ),
        r#""arn":true"#,
    );
    let changes =
        [("aws_iam_policy.guard", &*same), ("aws_iam_policy.app", &*quiet), (attach, &*swap)];
    let o = plan_of("att-swap", &changes, &config, &[]);
    assert!(o.text.contains("Deny removed") && o.text.contains("s3:DeleteBucket"), "{}", o.text);
}

#[test]
fn deletions_that_open_something() {
    let gone = delete(r#""bucket":"b","block_public_policy":true"#);
    let o = plan_of("del-pab", &[("aws_s3_bucket_public_access_block.x", &gone)], "", &[]);
    assert_eq!(o.code, 2, "{}", o.text);
    let deny = r#""role":"r","policy_arn":"arn:aws:iam::aws:policy/AWSDenyAll""#;
    let attach = "aws_iam_role_policy_attachment.x";
    let o = plan_of("del-deny", &[(attach, &delete(deny))], "", &[]);
    assert!(o.code == 2 && o.text.contains("detaches"), "{}", o.text);
    // unless the role goes with it
    let role = delete(r#""name":"r""#);
    let o = plan_of("del-role", &[(attach, &delete(deny)), ("aws_iam_role.r", &role)], "", &[]);
    assert_eq!(o.code, 0, "{}", o.text);
    // an endpoint without a policy lets everything through
    let only = r#"{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mine/*"}"#;
    let before = format!(r#""vpc_endpoint_id":"vpce-1","policy":"{}""#, doc(only));
    let o = plan_of("del-vpce", &[("aws_vpc_endpoint_policy.x", &delete(&before))], "", &[]);
    assert!(o.code == 1 && o.text.contains("No longer blocked"), "{}", o.text);
    let o = plan_of(
        "del-vpce2",
        &[("aws_vpc_endpoint_policy.x", &delete(&before))],
        "",
        &["--forbid", "public"],
    );
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn scps_do_not_stop_strangers() {
    let d = dir("scp-out");
    let w = |n: &str, s: &str| {
        let p = d.join(n);
        std::fs::write(&p, policy(s)).unwrap();
        p.to_str().unwrap().to_string()
    };
    let get = |who: &str| {
        format!(
            r#"{{"Effect":"Allow","Principal":{who},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}}"#
        )
    };
    let old = w("old.json", &get(r#"{"AWS":"111111111111"}"#));
    let new = w("new.json", &get("\"*\""));
    let scp = w("scp.json", r#"{"Effect":"Allow","Action":"ec2:*","Resource":"*"}"#);
    let o = run(&["diff", &old, &new, "--with", &scp]);
    assert!(o.code == 1 && o.text.contains("compared without them"), "{}", o.text);
    // a resource control policy does
    let rcp = w(
        "rcp.json",
        r#"{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"StringNotEqualsIfExists":{"aws:PrincipalAccount":"111111111111"}}}"#,
    );
    let full = w("full.json", r#"{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}"#);
    let o = run(&["diff", &old, &new, "--with", &format!("{full},{rcp}"), "--forbid", "public"]);
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn dynamic_blocks_are_not_in_the_configuration() {
    let config = r#"{"mode":"managed","type":"aws_iam_role","name":"dyn","expressions":{"name":{"constant_value":"r"}}}"#;
    let partly = create(
        r#""name":"r","inline_policy":[{"name":"x"}]"#,
        r#""inline_policy":[{"policy":true}]"#,
    );
    let o = plan_of("dyn", &[("aws_iam_role.dyn", &partly)], config, &[]);
    assert!(o.code == 2 && o.text.contains("inline_policy is known only"), "{}", o.text);
}

#[test]
fn holders_are_told_apart() {
    let perm = |qualifier: &str| {
        format!(
            r#""function_name":"f","qualifier":"{qualifier}","action":"lambda:InvokeFunction","principal":"999999999999""#
        )
    };
    let same = |a: &str| {
        format!(r#"{{"actions":["no-op"],"before":{{{a}}},"after":{{{a}}},"after_unknown":{{}}}}"#)
    };
    let changes = [
        ("aws_lambda_permission.dev", &*same(&perm("dev"))),
        ("aws_lambda_permission.prod", &*create(&perm("prod"), "")),
    ];
    assert_eq!(plan_of("lambda-q", &changes, "", &[]).code, 1);
    let open = r#""function_name":"f","action":"lambda:InvokeFunction","principal":"*""#;
    let url = format!(r#"{open},"invoked_via_function_url":true"#);
    let o = plan_of("lambda-url", &[("aws_lambda_permission.x", &update(&url, open))], "", &[]);
    assert_eq!(o.code, 1, "{}", o.text);
    // types this tool has no special knowledge of are compared one by one
    let all = doc(r#"{"Effect":"Allow","Principal":"*","Action":"codeartifact:*","Resource":"*"}"#);
    let repo = |domain: &str| {
        format!(r#""domain":"{domain}","repository":"npm","policy_document":"{all}""#)
    };
    let kind = "aws_codeartifact_repository_permissions_policy";
    let changes = [
        (&*format!("{kind}.dev"), &*same(&repo("dev"))),
        (&*format!("{kind}.prod"), &*create(&repo("prod"), "")),
    ];
    assert_eq!(plan_of("artifact", &changes, "", &[]).code, 1);
}

#[test]
fn grants_without_a_policy_document_are_listed() {
    for (kind, attrs) in [
        ("aws_ami_launch_permission", r#""group":"all""#),
        ("aws_lambda_layer_version_permission", r#""principal":"*""#),
        ("aws_cloudwatch_event_permission", r#""principal":"*""#),
        ("aws_snapshot_create_volume_permission", r#""account_id":"999999999999""#),
        ("aws_vpc_endpoint_service_allowed_principal", r#""principal_arn":"*""#),
        ("aws_ssm_document", r#""permissions":{"type":"Share","account_ids":"All"}"#),
        ("aws_s3_bucket", r#""acl":"public-read""#),
        ("aws_opensearchserverless_access_policy", r#""policy":"[{\"Principal\":[\"x\"]}]""#),
        (
            "awscc_iam_role",
            r#""managed_policy_arns":["arn:aws:iam::aws:policy/AdministratorAccess"]"#,
        ),
    ] {
        let o = plan_of("grants2", &[(&format!("{kind}.x"), &create(attrs, ""))], "", &[]);
        assert_eq!(o.code, 2, "{kind}\n{}", o.text);
    }
    for (kind, attrs) in [
        ("aws_s3_bucket", r#""acl":"private""#),
        ("aws_ecr_lifecycle_policy", r#""policy":"{\"rules\":[]}""#),
    ] {
        let o = plan_of("grants3", &[(&format!("{kind}.x"), &create(attrs, ""))], "", &[]);
        assert!(o.code == 0 && o.text.contains(kind), "{kind}\n{}", o.text);
    }
}

#[test]
fn errors_and_reasons_are_not_trusted_either() {
    let bad = r#"{"Sid":"x\u001b[2J\n::error::hi","Effect":"Allow","Foo":1,"Action":"s3:*","Resource":"*"}"#;
    let o = diff("spoof-error", bad, bad);
    assert!(o.code == 2 && !o.text.contains('\u{1b}') && !o.text.contains("\n::"), "{}", o.text);
    let key = "[click me](http://evil) <img src=x>";
    let new = format!(
        r#"{DENY},{{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*","Condition":{{"NumericEquals":{{"{key}":"1"}},"StringLike":{{"{key}":"a"}}}}}}"#
    );
    let d = dir("spoof-reason");
    let (a, b) = (d.join("old.json"), d.join("new.json"));
    std::fs::write(&a, policy(DENY)).unwrap();
    std::fs::write(&b, policy(&new)).unwrap();
    let o = run(&["diff", a.to_str().unwrap(), b.to_str().unwrap(), "--format", "markdown"]);
    let plain: String = o.text.split('`').step_by(2).collect();
    assert!(o.code == 2 && !plain.contains("click"), "{}", o.text);
}

#[test]
fn public_means_strangers() {
    let one = r#"{"Effect":"Allow","Principal":{"AWS":"123456789012"},"Action":"kms:Decrypt","Resource":"*"}"#;
    for cond in [
        r#"{"StringEquals":{"kms:CallerAccount":"111111111111"}}"#,
        r#"{"StringEquals":{"AWS:SourceOwner":"111111111111"}}"#,
        r#"{"StringEquals":{"aws:VpceOrgID":"o-mine"}}"#,
        r#"{"StringEquals":{"aws:VpceAccount":"111111111111"}}"#,
        r#"{"ArnLike":{"aws:SourceVpcArn":"arn:aws:ec2:*:111111111111:vpc/*"}}"#,
        r#"{"StringLike":{"aws:userId":"AROAEXAMPLE:*"}}"#,
    ] {
        let new = format!(
            r#"{one},{{"Effect":"Allow","Principal":{{"AWS":"*"}},"Action":"kms:Decrypt","Resource":"*","Condition":{cond}}}"#
        );
        let o = diff_forbid("not-public", one, &new, "public");
        assert_eq!(o.code, 0, "{cond}\n{}", o.text);
    }
    let mine = github("repo:acme/app:*");
    let o = diff_forbid("gh-prefix", &mine, &github("repo:acme*"), "public");
    assert!(o.code == 1 && o.text.contains("repo:acme-someone-else/"), "{}", o.text);
}

#[test]
fn examples_can_really_happen() {
    let get = |r: &str| {
        format!(
            r#"{{"Effect":"Allow","Principal":{{"AWS":"999999999999"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/{r}/*"}}"#
        )
    };
    // the variable is the caller's own account, so these two are the same
    let o = diff("own-account", &get("999999999999"), &get("${aws:PrincipalAccount}"));
    assert_ne!(o.code, 1, "{}", o.text);
    // the rule is about requests without TLS, so the example has to say so
    let d = dir("tls");
    let rule = d.join("rule.json");
    std::fs::write(&rule, policy(r#"{"Effect":"Deny","Action":"s3:GetObject","Resource":"*","Condition":{"BoolIfExists":{"aws:SecureTransport":"false"}}}"#)).unwrap();
    let new = format!(r#"{DENY},{{{ALLOW_GET},"Resource":"*"}}"#);
    let o = diff_forbid("tls", DENY, &new, rule.to_str().unwrap());
    assert!(o.code == 1 && o.text.contains("aws:securetransport = false"), "{}", o.text);
}

fn no_op(sides: &str) -> String {
    format!(
        r#"{{"actions":["no-op"],"before":{{{sides}}},"after":{{{sides}}},"after_unknown":{{}}}}"#
    )
}

#[test]
fn a_role_mirrors_policies_that_other_resources_own() {
    let deny = doc(DENY);
    let arn = "arn:aws:iam::123456789012:policy/guard";
    let config = r#"{"mode":"managed","type":"aws_iam_role","name":"r","expressions":{"name":{"constant_value":"r"}}}"#;
    let role = no_op(&format!(
        r#""name":"r","inline_policy":[{{"name":"deny","policy":"{deny}"}}],"managed_policy_arns":["{arn}"]"#
    ));
    let gone = delete(&format!(r#""name":"deny","role":"r","policy":"{deny}""#));
    let changes = [("aws_iam_role.r", &*role), ("aws_iam_role_policy.deny", &*gone)];
    let o = plan_of("mirror", &changes, config, &[]);
    assert!(o.code == 1 && o.text.contains("Deny removed"), "{}", o.text);

    let guard = no_op(&format!(r#""name":"guard","arn":"{arn}","policy":"{deny}""#));
    let off = delete(&format!(r#""role":"r","policy_arn":"{arn}""#));
    let changes = [
        ("aws_iam_role.r", &*role),
        ("aws_iam_policy.guard", &*guard),
        ("aws_iam_role_policy_attachment.x", &*off),
    ];
    let o = plan_of("mirror2", &changes, config, &[]);
    assert!(o.code == 1 && o.text.contains("Deny removed"), "{}", o.text);
}

#[test]
fn the_index_of_a_reference_counts() {
    let p = |action: &str| {
        let d = doc(&format!(r#"{{"Effect":"Allow","Action":"{action}","Resource":"*"}}"#));
        create(&format!(r#""name":"{}","policy":"{d}""#, &action[..3]), r#""arn":true"#)
    };
    let (a, b) = (p("s3:*"), p("sqs:SendMessage"));
    let has = no_op(&format!(
        r#""name":"q","role":"b","policy":"{}""#,
        doc(r#"{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}"#)
    ));
    let attach = create(r#""role":"b""#, r#""policy_arn":true"#);
    let changes = [
        (r#"aws_iam_policy.p[\"a\"]"#, &*a),
        (r#"aws_iam_policy.p[\"b\"]"#, &*b),
        ("aws_iam_role_policy.q", &*has),
        (r#"aws_iam_role_policy_attachment.x[\"b\"]"#, &*attach),
    ];
    let config = |refs: &str| {
        format!(
            r#"{{"mode":"managed","type":"aws_iam_role_policy_attachment","name":"x","expressions":{{"policy_arn":{{"references":[{refs}]}}}}}}"#
        )
    };
    let fixed = r#""aws_iam_policy.p[\"a\"].arn","aws_iam_policy.p[\"a\"]","aws_iam_policy.p""#;
    let o = plan_of("index", &changes, &config(fixed), &[]);
    let role = o.text.split("\n\n").position(|b| b.contains("role b")).expect("role b");
    let block = o.text.split("\n\n").skip(role).take(2).collect::<String>();
    assert!(block.contains("s3:") && block.contains("New access"), "{}", o.text);
    // the same index as the attachment
    let o = plan_of("index2", &changes, &config(r#""aws_iam_policy.p","each.key""#), &[]);
    assert!(o.text.contains("role b\n✓ No new access"), "{}", o.text);
    assert!(o.text.contains("policy s3:"), "{}", o.text);
}

#[test]
fn endpoint_policies_replace_what_was_there() {
    let p = |a: &str, r: &str| {
        doc(&format!(r#"{{"Effect":"Allow","Principal":"*","Action":"{a}","Resource":"{r}"}}"#))
    };
    let narrow = format!(
        r#""vpc_endpoint_id":"vpce-1","policy":"{}""#,
        p("s3:GetObject", "arn:aws:s3:::mine/*")
    );
    let wide = format!(r#""vpc_endpoint_id":"vpce-1","policy":"{}""#, p("s3:*", "*"));
    let (old, new) = (delete(&narrow), create(&wide, ""));
    let changes = [("aws_vpc_endpoint_policy.old", &*old), ("aws_vpc_endpoint_policy.new", &*new)];
    let o = plan_of("vpce-rename", &changes, "", &[]);
    assert_eq!(o.code, 1, "{}", o.text);
    let endpoint =
        no_op(&format!(r#""id":"vpce-1","policy":"{}""#, p("s3:GetObject", "arn:aws:s3:::mine/*")));
    let config = r#"{"mode":"managed","type":"aws_vpc_endpoint","name":"s3","expressions":{}}"#;
    let changes = [("aws_vpc_endpoint.s3", &*endpoint), ("aws_vpc_endpoint_policy.new", &*new)];
    let o = plan_of("vpce-inline", &changes, config, &[]);
    assert_eq!(o.code, 1, "{}", o.text);
    // the first policy of an endpoint only takes away
    let o = plan_of("vpce-first", &[("aws_vpc_endpoint_policy.new", &new)], "", &[]);
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn more_guards_and_a_vault() {
    for (kind, change) in [
        ("aws_ebs_snapshot_block_public_access", delete(r#""state":"block-all-sharing""#)),
        ("aws_ec2_image_block_public_access", delete(r#""state":"block-new-sharing""#)),
        ("aws_emr_block_public_access_configuration", delete(r#""id":"x""#)),
        (
            "aws_ebs_snapshot_block_public_access",
            update(r#""state":"block-all-sharing""#, r#""state":"unblocked""#),
        ),
        ("aws_backup_vault_policy", create(r#""backup_vault_name":"v""#, r#""policy":true"#)),
    ] {
        let o = plan_of("guards", &[(&format!("{kind}.x"), &change)], "", &[]);
        assert_eq!(o.code, 2, "{kind}\n{}", o.text);
    }
    // the role comes back under another address: its lost Deny matters
    let off = delete(r#""role":"r","policy_arn":"arn:aws:iam::aws:policy/AWSDenyAll""#);
    let (old, new) = (delete(r#""name":"r""#), create(r#""name":"r""#, ""));
    let changes = [
        ("aws_iam_role.r", &*old),
        ("module.m.aws_iam_role.r", &*new),
        ("aws_iam_role_policy_attachment.x", &*off),
    ];
    let o = plan_of("role-moves", &changes, "", &[]);
    assert!(o.code == 2 && o.text.contains("detaches"), "{}", o.text);
}

#[test]
fn public_in_one_region_is_public() {
    let one = r#"{"Effect":"Allow","Principal":{"AWS":"123456789012"},"Action":"s3:GetObject","Resource":"*"}"#;
    for cond in [
        r#"{"StringLike":{"s3:DataAccessPointArn":"arn:aws:s3:eu-west-1:*:accesspoint/*"}}"#,
        r#"{"ArnLike":{"aws:SourceVpcArn":"arn:aws:ec2:eu-west-1:*:vpc/*"}}"#,
        r#"{"StringLike":{"aws:userId":"*:deploy"}}"#,
    ] {
        let new = format!(
            r#"{one},{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{cond}}}"#
        );
        let o = diff_forbid("region", one, &new, "public");
        assert_eq!(o.code, 1, "{cond}\n{}", o.text);
    }
}

#[test]
fn what_the_docs_do_not_say_about_services() {
    let svc = |cond: &str| {
        format!(
            r#"{{"Effect":"Allow","Principal":{{"Service":"x.amazonaws.com"}},"Action":"s3:GetObject","Resource":"*","Condition":{cond}}}"#
        )
    };
    let old = r#"{"Effect":"Allow","Principal":{"AWS":"111111111111"},"Action":"s3:GetObject","Resource":"*"}"#;
    let present = svc(r#"{"Null":{"aws:PrincipalArn":"false"}}"#);
    let o = diff("svc-null", old, &format!("{old},{present}"));
    assert!(o.code == 2 && o.text.contains("do not say"), "{}", o.text);
    let named = svc(r#"{"StringEquals":{"aws:PrincipalAccount":"222222222222"}}"#);
    assert_eq!(diff("svc-named", old, &format!("{old},{named}")).code, 0);
}
