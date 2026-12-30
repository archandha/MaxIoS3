// Tests for the conditions of bucket policies.

use super::*;
use serde_json::json;

const ALICE: &str = "arn:aws:iam:::user/alice";

fn request() -> RequestContext {
    RequestContext {
        source_ip: "10.1.2.3".parse().unwrap(),
        secure: true,
        time: "2027-01-15T12:00:00Z".parse().unwrap(),
        user_agent: Some("aws-cli/2.0".into()),
        referer: None,
        prefix: Some("home/alice/".into()),
        delimiter: None,
    }
}

fn parse(condition: Value) -> Result<Conditions, String> {
    let conditions: Conditions = serde_json::from_value(condition).map_err(|e| e.to_string())?;
    conditions.validate().map(|()| conditions)
}

fn holds(condition: Value) -> bool {
    let conditions = parse(condition.clone()).unwrap_or_else(|e| panic!("{condition}: {e}"));
    conditions.hold(&request(), ALICE, "s3:ListBucket").unwrap()
}

#[test]
fn operators_compare_as_they_say() {
    for (operator, key, value, expected) in [
        ("IpAddress", "aws:SourceIp", json!("10.0.0.0/8"), true),
        (
            "IpAddress",
            "AWS:sourceip",
            json!(["192.0.2.1", "10.1.2.3"]),
            true,
        ),
        ("IpAddress", "aws:SourceIp", json!("192.168.0.0/16"), false),
        ("NotIpAddress", "aws:SourceIp", json!("10.0.0.0/8"), false),
        // None of them may match.
        (
            "NotIpAddress",
            "aws:SourceIp",
            json!(["192.0.2.1", "10.0.0.0/8"]),
            false,
        ),
        (
            "NotIpAddress",
            "aws:SourceIp",
            json!(["192.0.2.1", "::1"]),
            true,
        ),
        ("Bool", "aws:SecureTransport", json!("true"), true),
        ("Bool", "aws:SecureTransport", json!(false), false),
        (
            "DateLessThan",
            "aws:CurrentTime",
            json!("2027-01-15T12:00:01Z"),
            true,
        ),
        (
            "DateLessThan",
            "aws:CurrentTime",
            json!("2027-01-15T13:00:00+01:00"),
            false,
        ),
        (
            "DateLessThanEquals",
            "aws:CurrentTime",
            json!("2027-01-15T12:00:00Z"),
            true,
        ),
        (
            "DateGreaterThan",
            "aws:CurrentTime",
            json!("2027-01-15"),
            true,
        ),
        (
            "DateGreaterThanEquals",
            "aws:CurrentTime",
            json!("2027-01-16"),
            false,
        ),
        ("DateEquals", "aws:CurrentTime", json!(1800014400), true),
        (
            "DateNotEquals",
            "aws:CurrentTime",
            json!("1800014400"),
            false,
        ),
        (
            "StringEquals",
            "aws:username",
            json!(["bob", "alice"]),
            true,
        ),
        ("StringEquals", "aws:username", json!("Alice"), false),
        (
            "StringEqualsIgnoreCase",
            "aws:username",
            json!("ALICE"),
            true,
        ),
        (
            "StringNotEqualsIgnoreCase",
            "aws:username",
            json!("ALICE"),
            false,
        ),
        (
            "StringNotEquals",
            "aws:username",
            json!(["bob", "alice"]),
            false,
        ),
        ("StringEquals", "aws:UserAgent", json!("aws-cli/*"), false),
        ("StringLike", "aws:UserAgent", json!("aws-cli/?.*"), true),
        ("StringNotLike", "aws:UserAgent", json!("aws-cli/*"), false),
        ("StringLike", "s3:prefix", json!("home/alice/*"), true),
        ("StringLike", "s3:prefix", json!("home/bob/*"), false),
    ] {
        let condition = json!({ operator: { key: value } });
        assert_eq!(holds(condition.clone()), expected, "{condition}");
    }
}

#[test]
fn what_is_missing_equals_nothing() {
    for (operator, value, expected) in [
        ("StringEquals", "x", false),
        ("StringLike", "*", false),
        ("StringNotEquals", "x", true),
        ("StringNotLike", "*", true),
        ("StringEqualsIfExists", "x", true),
        ("StringNotLikeIfExists", "*", true),
        ("Null", "true", true),
        ("Null", "false", false),
    ] {
        for key in ["aws:Referer", "s3:delimiter"] {
            assert_eq!(
                holds(json!({operator: {key: value}})),
                expected,
                "{operator}"
            );
        }
    }
    assert!(!holds(
        json!({"StringEqualsIfExists": {"aws:username": "bob"}})
    ));
    assert!(holds(json!({"Null": {"aws:username": false}})));

    // Without a signature there is no name, and only a listing has a prefix.
    let name = parse(json!({"StringLike": {"aws:username": "*"}})).unwrap();
    assert!(!name.hold(&request(), ANYBODY, "s3:ListBucket").unwrap());
    let prefix = parse(json!({"StringLike": {"s3:prefix": "*"}})).unwrap();
    assert!(!prefix.hold(&request(), ALICE, "s3:GetObject").unwrap());
}

#[test]
fn all_conditions_have_to_be_met() {
    let with = |ip: &str, secure: bool, name: &str| {
        holds(
            json!({"IpAddress": {"aws:SourceIp": ip}, "Bool": {"aws:SecureTransport": secure},
            "StringEquals": {"aws:username": name, "s3:prefix": "home/alice/"}}),
        )
    };
    assert!(with("10.0.0.0/8", true, "alice"));
    assert!(!with("11.0.0.0/8", true, "alice"));
    assert!(!with("10.0.0.0/8", false, "alice"));
    assert!(!with("10.0.0.0/8", true, "bob"));
}

#[test]
fn what_is_not_understood_is_refused() {
    for condition in [
        json!("x"),
        json!({"IpAddress": "10.0.0.0/8"}),
        json!({"IpAddress": {}}),
        json!({"IpAddress": {"aws:SourceIp": []}}),
        json!({"IpAddress": {"aws:SourceIp": "10.0.0.0/33"}}),
        json!({"IpAddress": {"aws:SourceIp": null}}),
        json!({"IpAddress": {"aws:SourceVpc": "vpc-1"}}),
        json!({"ipaddress": {"aws:SourceIp": "10.0.0.0/8"}}),
        json!({"StringEquals": {"aws:SourceIp": "10.0.0.1"}}),
        json!({"Bool": {"aws:SecureTransport": "yes"}}),
        json!({"Bool": {"aws:username": "true"}}),
        json!({"DateLessThan": {"aws:CurrentTime": "tomorrow"}}),
        json!({"NumericLessThan": {"s3:max-keys": "10"}}),
        json!({"StringEquals": {"aws:username": {"a": 1}}}),
        json!({"StringLike": {"s3:prefix": "home/${aws:username}/*"}}),
        json!({"ForAnyValue:StringEquals": {"aws:username": "alice"}}),
        json!({"NullIfExists": {"aws:Referer": "true"}}),
        json!({"Null": {"aws:Referer": ["true", "false"]}}),
    ] {
        assert!(parse(condition.clone()).is_err(), "{condition}");
    }
}

/// Usually the last one wins, and nobody notices that the first is gone.
#[test]
fn a_condition_cannot_be_there_twice() {
    for text in [
        r#"{"IpAddress": {"aws:SourceIp": "10.0.0.1"}, "IpAddress": {"aws:SourceIp": "::/0"}}"#,
        r#"{"IpAddress": {"aws:SourceIp": "10.0.0.1", "aws:SourceIp": "0.0.0.0/0"}}"#,
    ] {
        let error = serde_json::from_str::<Conditions>(text).unwrap_err();
        assert!(error.to_string().contains("twice"), "{error}");
    }
}
