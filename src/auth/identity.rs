//! Policies that belong to a user or a group instead of a bucket.
//!
//! They look like bucket policies without a `Principal`. Internally they become
//! bucket policies for everybody, which are only ever asked about the user they
//! belong to.

use super::context::RequestContext;
use super::policy::{PolicyEvaluator, PolicyResult};
use crate::metadata::bucket::{BucketPolicy, PolicyStatement};
use serde::Deserialize;
use serde_json::Value;

/// What can be allowed to users who are no administrators. Policies and groups
/// are not among them: whoever may change those can allow themselves anything.
const ADMIN_ACTIONS: &[&str] = &[
    "admin:ListUsers",
    "admin:CreateUser",
    "admin:DeleteUser",
    "admin:EnableUser",
    "admin:DisableUser",
    "admin:ListBuckets",
    "admin:SetBucketOwner",
];

/// To manage their own access keys. Everybody may, unless it is denied.
pub const MANAGE_KEYS: &str = "user:ManageKeys";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "Id")]
    id: Option<String>,
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "Statement")]
    statements: Vec<Statement>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    #[serde(rename = "Sid")]
    sid: Option<String>,
    #[serde(rename = "Effect")]
    effect: String,
    #[serde(rename = "Action")]
    action: Value,
    #[serde(rename = "Resource")]
    resource: Value,
    #[serde(rename = "Condition")]
    condition: Option<super::condition::Conditions>,
}

/// Everything that is allowed or denied to one user.
#[derive(Debug, Default, Clone)]
pub struct IdentityPolicies(Vec<BucketPolicy>);

impl IdentityPolicies {
    /// Reads policies from the database.
    pub fn parse(texts: &[String]) -> Result<Self, String> {
        let policies: Result<_, _> = texts.iter().map(|text| parse(text)).collect();
        policies.map(Self)
    }

    pub fn evaluate(
        &self,
        user_id: &str,
        action: &str,
        resource: &str,
        request: &RequestContext,
    ) -> PolicyResult {
        let principal = format!("arn:aws:iam:::user/{user_id}");
        self.0.iter().fold(PolicyResult::Default, |result, policy| {
            result.and(PolicyEvaluator::evaluate(
                policy, &principal, action, resource, request,
            ))
        })
    }

    /// Whether this user is a partial administrator.
    pub fn allow_administration(&self) -> bool {
        self.0
            .iter()
            .flat_map(|policy| &policy.statements)
            .any(|s| s.effect == "Allow" && texts(&s.action).any(is_admin))
    }
}

fn parse(text: &str) -> Result<BucketPolicy, String> {
    let document: Document = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let statements = document.statements.into_iter().map(|s| PolicyStatement {
        sid: s.sid,
        effect: s.effect,
        principal: Value::String("*".into()),
        action: s.action,
        resource: s.resource,
        condition: s.condition,
    });
    Ok(BucketPolicy {
        id: document.id,
        version: document.version,
        statements: statements.collect(),
    })
}

fn texts(value: &Value) -> impl Iterator<Item = &str> {
    let list = match value {
        Value::Array(list) => list.as_slice(),
        single => std::slice::from_ref(single),
    };
    list.iter().filter_map(Value::as_str)
}

fn is_admin(action: &str) -> bool {
    action.to_ascii_lowercase().starts_with("admin:")
}

/// Refuses a policy that would not do what it says. `s3_actions` are the ones
/// this server asks about.
pub fn validate(text: &str, s3_actions: &[String]) -> Result<(), String> {
    let policy = parse(text)?;
    if policy.statements.is_empty() {
        return Err("The policy has no statement".into());
    }
    PolicyEvaluator::validate(&policy)?;
    for statement in &policy.statements {
        for action in texts(&statement.action) {
            let known = |name: &str| {
                PolicyEvaluator::wildcard_match(
                    &action.to_ascii_lowercase(),
                    &name.to_ascii_lowercase(),
                )
            };
            if is_admin(action) {
                if !ADMIN_ACTIONS.iter().any(|name| known(name)) {
                    return Err(format!("Unknown action: {action}"));
                }
            } else if action.to_ascii_lowercase().starts_with("user:") && known(MANAGE_KEYS) {
                continue;
            } else if !action.to_ascii_lowercase().starts_with("s3:") {
                // A plain `*` would make somebody an administrator by accident.
                return Err(format!(
                    "Invalid action: {action}, it must be {MANAGE_KEYS} or start with s3: or admin:"
                ));
            } else if statement.effect == "Deny" && !s3_actions.iter().any(|name| known(name)) {
                return Err(format!(
                    "This server does not check {action}, denying it would have no effect"
                ));
            }
        }
        if texts(&statement.resource).any(|r| r != "*" && !r.starts_with("arn:aws:")) {
            return Err("A Resource must be * or start with arn:aws:".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(effect: &str, action: &str, resource: &str) -> String {
        format!(
            r#"{{"Version":"2012-10-17","Statement":[
                {{"Effect":"{effect}","Action":"{action}","Resource":"{resource}"}}]}}"#
        )
    }

    fn check(effect: &str, action: &str) -> Result<(), String> {
        validate(&policy(effect, action, "*"), &["s3:PutObject".into()])
    }

    #[test]
    fn a_policy_without_an_effect_is_refused() {
        assert!(check("Allow", "s3:GetObjectVersion").is_ok());
        assert!(check("Deny", "s3:Put*").is_ok());
        assert!(check("Deny", "s3:PutObjekt").is_err());
        assert!(check("Allow", "admin:createuser").is_ok());
        assert!(check("Allow", "admin:SetPolicy").is_err());
        assert!(check("Deny", "user:ManageKeys").is_ok());
        assert!(check("Deny", "user:ManageKey").is_err());
        assert!(check("Deny", "*:*").is_err());
        assert!(check("Allow", "*").is_err());
        assert!(check("Maybe", "s3:PutObject").is_err());
        assert!(validate(&policy("Allow", "s3:*", "bucket/*"), &[]).is_err());
        assert!(validate(r#"{"Version":"1","Statement":[]}"#, &[]).is_err());
        let with_principal =
            policy("Allow", "s3:*", "*").replace("{\"Eff", "{\"Principal\":\"*\",\"Eff");
        assert!(validate(&with_principal, &[]).is_err());
    }

    #[test]
    fn a_refusal_in_any_policy_wins() {
        let context = RequestContext::for_tests();
        let ask = |texts: &[String], action: &str| {
            let policies = IdentityPolicies::parse(texts).unwrap();
            policies.evaluate("alice", action, "arn:aws:s3:::b/k", &context)
        };
        let allow = policy("Allow", "s3:*", "arn:aws:s3:::b/*");
        let deny = policy("Deny", "s3:DeleteObject", "*");
        for texts in [[allow.clone(), deny.clone()], [deny, allow]] {
            assert_eq!(ask(&texts, "s3:DeleteObject"), PolicyResult::Deny);
            assert_eq!(ask(&texts, "s3:PutObject"), PolicyResult::Allow);
            assert_eq!(ask(&texts, "admin:CreateUser"), PolicyResult::Default);
        }
        assert_eq!(ask(&[], "s3:PutObject"), PolicyResult::Default);
    }

    #[test]
    fn partial_administrators_are_recognised() {
        let is = |effect, action| {
            let policies = IdentityPolicies::parse(&[policy(effect, action, "*")]).unwrap();
            policies.allow_administration()
        };
        assert!(is("Allow", "Admin:List*"));
        assert!(!is("Deny", "admin:*"));
        assert!(!is("Allow", "s3:*"));
    }
}
