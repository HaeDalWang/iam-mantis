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
    let o = diff("ip", &ip("10.0.0.0/9"), &ip("10.0.0.0/8"));
    assert!(o.code == 1 && o.text.contains("10.128.0.0"), "{}", o.text);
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
    // renaming the resource is not a change for the role
    assert!(section("aws_iam_role_policy.queue_worker").contains("No new access"), "{}", o.text);
    assert!(!o.text.contains("aws_iam_role_policy_attachment.metrics"), "{}", o.text);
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
