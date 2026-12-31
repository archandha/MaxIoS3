//! Bucket policy evaluation for the MaxIOs3 server.
//! This file implements the logic for parsing and evaluating S3-compatible JSON bucket policies.
//! It supports matching principals, actions, and resources with wildcard support.
//! The `PolicyEvaluator` determines if a request should be allowed or denied based on the defined policies.

use super::condition::check_variables;
use super::context::RequestContext;
use crate::metadata::bucket::{BucketPolicy, PolicyStatement};
use serde_json::Value;

pub struct PolicyEvaluator;

/// The principal of a request without credentials. It is matched by statements
/// for everybody, and by no others.
pub const ANYBODY: &str = "*";

impl PolicyEvaluator {
    /// Refuses a policy that would not do what it says.
    pub fn validate(policy: &BucketPolicy) -> Result<(), String> {
        let texts = |value: &Value| match value {
            Value::String(_) => true,
            Value::Array(list) => !list.is_empty() && list.iter().all(Value::is_string),
            _ => false,
        };
        for statement in &policy.statements {
            if !matches!(statement.effect.as_str(), "Allow" | "Deny") {
                return Err(format!("Invalid effect: {}", statement.effect));
            }
            let principal = match &statement.principal {
                Value::String(_) => true,
                Value::Object(kinds) => kinds.len() == 1 && kinds.get("AWS").is_some_and(texts),
                _ => false,
            };
            if !principal {
                return Err("Invalid principal in policy".into());
            }
            if !texts(&statement.action) || !texts(&statement.resource) {
                return Err("Action and Resource must be a text or a list of texts".into());
            }
            match &statement.resource {
                Value::Array(list) => list
                    .iter()
                    .filter_map(Value::as_str)
                    .try_for_each(check_variables),
                single => single.as_str().map_or(Ok(()), check_variables),
            }?;
            if let Some(condition) = &statement.condition {
                condition.validate()?;
            }
        }
        Ok(())
    }

    /// Whether the policy allows anything to everybody. Conditions do not count:
    /// one such as `aws:Referer` keeps nobody out.
    pub fn is_public(policy: &BucketPolicy) -> bool {
        policy
            .statements
            .iter()
            .any(|s| s.effect == "Allow" && Self::matches_principal(&s.principal, ANYBODY))
    }

    pub fn evaluate(
        policy: &BucketPolicy,
        principal_arn: &str,
        action: &str,
        resource_arn: &str,
        request: &RequestContext,
    ) -> PolicyResult {
        let mut result = PolicyResult::Default;

        for statement in &policy.statements {
            if Self::matches_principal(&statement.principal, principal_arn)
                && Self::matches_action(&statement.action, action)
                && Self::matches_resource(&statement.resource, resource_arn)
                && Self::conditions_hold(statement, request, principal_arn, action)
            {
                if statement.effect == "Deny" {
                    return PolicyResult::Deny;
                } else if statement.effect == "Allow" {
                    result = PolicyResult::Allow;
                }
            }
        }

        result
    }

    fn conditions_hold(
        statement: &PolicyStatement,
        request: &RequestContext,
        principal: &str,
        action: &str,
    ) -> bool {
        let Some(condition) = &statement.condition else {
            return true;
        };
        condition
            .hold(request, principal, action)
            .unwrap_or_else(|error| {
                tracing::error!(error, "A bucket policy has an invalid condition");
                // In doubt against access.
                statement.effect == "Deny"
            })
    }

    fn matches_principal(principal: &Value, principal_arn: &str) -> bool {
        match principal {
            Value::String(s) => s == "*" || s == principal_arn,
            Value::Object(obj) => {
                if let Some(aws) = obj.get("AWS") {
                    match aws {
                        Value::String(s) => s == "*" || s == principal_arn,
                        Value::Array(arr) => arr
                            .iter()
                            .any(|v| v.as_str() == Some("*") || v.as_str() == Some(principal_arn)),
                        _ => false,
                    }
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn matches_action(action: &Value, requested_action: &str) -> bool {
        match action {
            Value::String(s) => Self::matches_action_name(s, requested_action),
            Value::Array(arr) => arr.iter().any(|v| {
                if let Some(s) = v.as_str() {
                    Self::matches_action_name(s, requested_action)
                } else {
                    false
                }
            }),
            _ => false,
        }
    }

    /// The names of actions are not case-sensitive.
    fn matches_action_name(pattern: &str, action: &str) -> bool {
        Self::wildcard_match(&pattern.to_ascii_lowercase(), &action.to_ascii_lowercase())
    }

    fn matches_resource(resource: &Value, requested_resource: &str) -> bool {
        match resource {
            Value::String(s) => Self::wildcard_match(s, requested_resource),
            Value::Array(arr) => arr.iter().any(|v| {
                if let Some(s) = v.as_str() {
                    Self::wildcard_match(s, requested_resource)
                } else {
                    false
                }
            }),
            _ => false,
        }
    }

    /// `*` stands for any text and `?` for one character, anywhere.
    pub(super) fn wildcard_match(pattern: &str, text: &str) -> bool {
        let (pattern, text): (Vec<char>, Vec<char>) =
            (pattern.chars().collect(), text.chars().collect());
        let (mut p, mut t) = (0, 0);
        // The last star, and how far into the text it reaches.
        let mut star: Option<(usize, usize)> = None;
        while t < text.len() {
            if pattern.get(p) == Some(&'*') {
                star = Some((p, t));
                p += 1;
            } else if pattern.get(p).is_some_and(|c| *c == '?' || *c == text[t]) {
                p += 1;
                t += 1;
            } else if let Some((at, reach)) = star {
                star = Some((at, reach + 1));
                p = at + 1;
                t = reach + 1;
            } else {
                return false;
            }
        }
        pattern[p..].iter().all(|c| *c == '*')
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PolicyResult {
    Allow,
    Deny,
    Default,
}

impl PolicyResult {
    /// What two policies say together. A refusal wins.
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Allow, _) | (_, Self::Allow) => Self::Allow,
            _ => Self::Default,
        }
    }
}

#[cfg(test)]
#[path = "tests/policy.rs"]
mod tests;
