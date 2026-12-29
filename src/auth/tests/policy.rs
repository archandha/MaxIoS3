// Tests for bucket policy evaluation logic, covering principal matching, effect
// precedence (explicit Deny overrides Allow), wildcard resources, and multi-action statements.

use super::*;
use crate::metadata::bucket::PolicyStatement;
use serde_json::json;

fn create_test_policy(statements: Vec<PolicyStatement>) -> BucketPolicy {
    BucketPolicy {
        id: None,
        version: "2012-10-17".to_string(),
        statements,
    }
}

#[test]
fn test_allow_all_principal() {
    let policy = create_test_policy(vec![PolicyStatement {
        sid: None,
        effect: "Allow".to_string(),
        principal: json!("*"),
        action: json!("s3:GetObject"),
        resource: json!("arn:aws:s3:::mybucket/*"),
    }]);

    let result = PolicyEvaluator::evaluate(
        &policy,
        "arn:aws:iam:::user/someuser",
        "s3:GetObject",
        "arn:aws:s3:::mybucket/photo.jpg",
    );
    assert_eq!(result, PolicyResult::Allow);
}

#[test]
fn test_deny_specific_user() {
    let policy = create_test_policy(vec![
        PolicyStatement {
            sid: Some("AllowAll".to_string()),
            effect: "Allow".to_string(),
            principal: json!("*"),
            action: json!("s3:*"),
            resource: json!("*"),
        },
        PolicyStatement {
            sid: Some("DenyBadUser".to_string()),
            effect: "Deny".to_string(),
            principal: json!("arn:aws:iam:::user/baduser"),
            action: json!("s3:GetObject"),
            resource: json!("arn:aws:s3:::mybucket/*"),
        },
    ]);

    let result = PolicyEvaluator::evaluate(
        &policy,
        "arn:aws:iam:::user/baduser",
        "s3:GetObject",
        "arn:aws:s3:::mybucket/secret.txt",
    );
    assert_eq!(result, PolicyResult::Deny);

    let result_other = PolicyEvaluator::evaluate(
        &policy,
        "arn:aws:iam:::user/gooduser",
        "s3:GetObject",
        "arn:aws:s3:::mybucket/secret.txt",
    );
    assert_eq!(result_other, PolicyResult::Allow);
}

#[test]
fn test_wildcard_resource() {
    let policy = create_test_policy(vec![PolicyStatement {
        sid: None,
        effect: "Allow".to_string(),
        principal: json!("*"),
        action: json!("s3:GetObject"),
        resource: json!("arn:aws:s3:::mybucket/public/*"),
    }]);

    assert_eq!(
        PolicyEvaluator::evaluate(
            &policy,
            "any",
            "s3:GetObject",
            "arn:aws:s3:::mybucket/public/file.txt"
        ),
        PolicyResult::Allow
    );

    assert_eq!(
        PolicyEvaluator::evaluate(
            &policy,
            "any",
            "s3:GetObject",
            "arn:aws:s3:::mybucket/private/file.txt"
        ),
        PolicyResult::Default
    );
}

#[test]
fn test_multiple_actions() {
    let policy = create_test_policy(vec![PolicyStatement {
        sid: None,
        effect: "Allow".to_string(),
        principal: json!("*"),
        action: json!(["s3:GetObject", "s3:PutObject"]),
        resource: json!("*"),
    }]);

    assert_eq!(
        PolicyEvaluator::evaluate(&policy, "any", "s3:GetObject", "any"),
        PolicyResult::Allow
    );
    assert_eq!(
        PolicyEvaluator::evaluate(&policy, "any", "s3:PutObject", "any"),
        PolicyResult::Allow
    );
    assert_eq!(
        PolicyEvaluator::evaluate(&policy, "any", "s3:DeleteObject", "any"),
        PolicyResult::Default
    );
}

fn parse(statement: serde_json::Value) -> Result<BucketPolicy, String> {
    let policy = json!({"Version": "2012-10-17", "Id": "test", "Statement": [statement]});
    let policy: BucketPolicy = serde_json::from_value(policy).map_err(|e| e.to_string())?;
    PolicyEvaluator::validate(&policy).map(|()| policy)
}

#[test]
fn a_policy_that_is_not_fully_understood_is_refused() {
    let with = |name: &str, value: serde_json::Value| {
        let mut statement = json!({"Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"});
        statement[name] = value;
        parse(statement)
    };
    assert!(with("Sid", json!("read")).is_ok());
    assert!(with("Principal", json!({"AWS": ["*"]})).is_ok());
    let condition = json!({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}});
    assert!(with("Condition", condition)
        .unwrap_err()
        .contains("Condition"));
    assert!(with("NotAction", json!("s3:PutObject")).is_err());
    assert!(with("Effect", json!("deny")).is_err());
    assert!(with("Principal", json!({"Service": "x"})).is_err());
    assert!(with("Action", json!([])).is_err());
}

#[test]
fn only_a_statement_for_everybody_reaches_anonymous_requests() {
    let get = |principal: serde_json::Value| {
        let policy = parse(json!({"Effect": "Allow", "Principal": principal,
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}))
        .unwrap();
        let result =
            PolicyEvaluator::evaluate(&policy, ANYBODY, "s3:GetObject", "arn:aws:s3:::b/k");
        assert_eq!(
            PolicyEvaluator::is_public(&policy),
            result == PolicyResult::Allow
        );
        result
    };
    assert_eq!(get(json!("*")), PolicyResult::Allow);
    assert_eq!(get(json!({"AWS": "*"})), PolicyResult::Allow);
    for named in ["arn:aws:iam:::user/alice", "arn:aws:iam:::user/*", ""] {
        assert_eq!(get(json!({ "AWS": named })), PolicyResult::Default);
    }
}

#[test]
fn wildcards_work_anywhere() {
    let m = PolicyEvaluator::wildcard_match;
    assert!(m("b/*.jpg", "b/a/x.jpg") && !m("b/*.jpg", "b/x.jpg.txt"));
    assert!(m("*secret*", "b/my-secret.txt") && m("a*b*c", "a-b-b-c") && !m("a*b*c", "a-c-b"));
    assert!(m("b/?.txt", "b/ü.txt") && !m("b/?.txt", "b/12.txt"));
    assert!(m("b/k", "b/k") && !m("b/k", "b/k2") && m("b/k*", "b/k") && !m("", "b"));
    assert!(PolicyEvaluator::matches_action_name(
        "S3:getobject*",
        "s3:GetObjectTagging"
    ));
}
