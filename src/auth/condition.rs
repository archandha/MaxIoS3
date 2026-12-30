//! The `Condition` element of a bucket policy.

use super::context::{Network, RequestContext};
use super::policy::{PolicyEvaluator, ANYBODY};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Operators, each with the keys it is applied to and the values these are
/// compared with.
pub type Conditions = UniqueMap<UniqueMap<Value>>;

/// A JSON object in which no name is there twice. Usually the last one wins,
/// and a condition would be lost.
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct UniqueMap<V>(BTreeMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for UniqueMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<V> {
            type Value = UniqueMap<V>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((name, value)) = entries.next_entry::<String, V>()? {
                    if map.contains_key(&name) {
                        let message = format!("{name} is there twice");
                        return Err(serde::de::Error::custom(message));
                    }
                    map.insert(name, value);
                }
                Ok(UniqueMap(map))
            }
        }
        deserializer.deserialize_map(Visitor(Default::default()))
    }
}

/// What a request says about a key.
enum Fact<'a> {
    Text(&'a str),
    Address(IpAddr),
    Bool(bool),
    Time(DateTime<Utc>),
}

#[derive(Debug, Clone, Copy)]
enum Key {
    SourceIp,
    SecureTransport,
    CurrentTime,
    Username,
    UserAgent,
    Referer,
    Prefix,
    Delimiter,
}

impl Key {
    /// The names of keys are not case-sensitive.
    fn parse(name: &str) -> Result<Self, String> {
        Ok(match name.to_ascii_lowercase().as_str() {
            "aws:sourceip" => Self::SourceIp,
            "aws:securetransport" => Self::SecureTransport,
            "aws:currenttime" => Self::CurrentTime,
            "aws:username" => Self::Username,
            "aws:useragent" => Self::UserAgent,
            "aws:referer" => Self::Referer,
            "s3:prefix" => Self::Prefix,
            "s3:delimiter" => Self::Delimiter,
            _ => return Err(format!("Unsupported condition key: {name}")),
        })
    }

    fn fact<'a>(
        self,
        request: &'a RequestContext,
        principal: &'a str,
        action: &str,
    ) -> Option<Fact<'a>> {
        // Only a listing has these.
        let of_list = |value: &'a Option<String>| {
            let value = value.as_deref().filter(|_| action == "s3:ListBucket");
            value.map(Fact::Text)
        };
        match self {
            Self::SourceIp => Some(Fact::Address(request.source_ip)),
            Self::SecureTransport => Some(Fact::Bool(request.secure)),
            Self::CurrentTime => Some(Fact::Time(request.time)),
            Self::Username => (principal != ANYBODY)
                .then(|| Fact::Text(principal.rsplit_once(":user/").map_or("", |(_, id)| id))),
            Self::UserAgent => request.user_agent.as_deref().map(Fact::Text),
            Self::Referer => request.referer.as_deref().map(Fact::Text),
            Self::Prefix => of_list(&request.prefix),
            Self::Delimiter => of_list(&request.delimiter),
        }
    }
}

/// A value to compare with.
#[derive(Debug)]
enum Wanted {
    Equal(String),
    EqualIgnoringCase(String),
    Like(String),
    Network(Network),
    Bool(bool),
    Time(DateTime<Utc>, fn(&DateTime<Utc>, &DateTime<Utc>) -> bool),
    /// Whether the request must say nothing about the key.
    Missing(bool),
}

impl Wanted {
    fn matches(&self, fact: &Fact) -> bool {
        match (self, fact) {
            (Self::Equal(wanted), Fact::Text(text)) => wanted == text,
            (Self::EqualIgnoringCase(wanted), Fact::Text(text)) => {
                wanted.to_lowercase() == text.to_lowercase()
            }
            (Self::Like(pattern), Fact::Text(text)) => {
                PolicyEvaluator::wildcard_match(pattern, text)
            }
            (Self::Network(network), Fact::Address(address)) => network.contains(*address),
            (Self::Bool(wanted), Fact::Bool(value)) => wanted == value,
            (Self::Time(wanted, compare), Fact::Time(time)) => compare(time, wanted),
            _ => false,
        }
    }
}

#[derive(Debug)]
struct Test {
    key: Key,
    /// One of them has to match, or none if the test is negated.
    wanted: Vec<Wanted>,
    negated: bool,
    if_exists: bool,
}

impl Test {
    fn parse(operator: &str, name: &str, values: &Value) -> Result<Self, String> {
        let key = Key::parse(name)?;
        let (base, if_exists) = match operator.strip_suffix("IfExists") {
            Some(base) if base != "Null" => (base, true),
            _ => (operator, false),
        };
        let (kind, negated) = match base {
            "StringNotEquals" => ("StringEquals", true),
            "StringNotEqualsIgnoreCase" => ("StringEqualsIgnoreCase", true),
            "StringNotLike" => ("StringLike", true),
            "NotIpAddress" => ("IpAddress", true),
            "DateNotEquals" => ("DateEquals", true),
            other => (other, false),
        };
        let values = match values {
            Value::Array(list) if list.is_empty() => {
                return Err(format!("{operator} has no value for {name}"));
            }
            Value::Array(list) => list.as_slice(),
            single => std::slice::from_ref(single),
        };
        let is_text = !matches!(key, Key::SourceIp | Key::SecureTransport | Key::CurrentTime);
        let wanted = |value: &Value| -> Result<Wanted, String> {
            let invalid = || format!("Invalid value for {name}: {value}");
            // Booleans and numbers may be written with or without quotes.
            let text = match value {
                Value::String(text) => text.clone(),
                Value::Bool(_) | Value::Number(_) => value.to_string(),
                _ => return Err(invalid()),
            };
            check_variables(&text)?;
            let boolean = || match text.to_ascii_lowercase().as_str() {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => Err(invalid()),
            };
            let time = |compare| {
                parse_time(&text)
                    .map(|time| Wanted::Time(time, compare))
                    .ok_or_else(invalid)
            };
            match (kind, key) {
                ("Null", _) => boolean().map(Wanted::Missing),
                ("StringEquals", _) if is_text => Ok(Wanted::Equal(text)),
                ("StringEqualsIgnoreCase", _) if is_text => Ok(Wanted::EqualIgnoringCase(text)),
                ("StringLike", _) if is_text => Ok(Wanted::Like(text)),
                ("IpAddress", Key::SourceIp) => text.parse().map(Wanted::Network),
                ("Bool", Key::SecureTransport) => boolean().map(Wanted::Bool),
                ("DateEquals", Key::CurrentTime) => time(DateTime::eq),
                ("DateLessThan", Key::CurrentTime) => time(DateTime::lt),
                ("DateLessThanEquals", Key::CurrentTime) => time(DateTime::le),
                ("DateGreaterThan", Key::CurrentTime) => time(DateTime::gt),
                ("DateGreaterThanEquals", Key::CurrentTime) => time(DateTime::ge),
                _ => Err(format!("{operator} is not supported for {name}")),
            }
        };
        Ok(Self {
            key,
            wanted: values.iter().map(wanted).collect::<Result<_, _>>()?,
            negated,
            if_exists,
        })
    }

    fn holds(&self, fact: Option<Fact>) -> bool {
        if let [Wanted::Missing(missing), ..] = self.wanted[..] {
            return self.wanted.len() == 1 && fact.is_none() == missing;
        }
        match fact {
            Some(fact) => self.wanted.iter().any(|w| w.matches(&fact)) != self.negated,
            // What is not there is not equal to anything.
            None => self.if_exists || self.negated,
        }
    }
}

/// `2027-01-31`, `2027-01-31T12:00:00Z` or seconds since 1970.
fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    if let Ok(seconds) = text.parse() {
        return DateTime::from_timestamp(seconds, 0);
    }
    if let Ok(day) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Some(day.and_hms_opt(0, 0, 0)?.and_utc());
    }
    let time = DateTime::parse_from_rfc3339(text).ok()?;
    Some(time.with_timezone(&Utc))
}

/// Refuses variables such as `${aws:username}`. Taken literally, they would
/// match nothing, and a Deny would have no effect.
pub fn check_variables(text: &str) -> Result<(), String> {
    match text.contains("${") {
        true => Err(format!("Policy variables are not supported: {text}")),
        false => Ok(()),
    }
}

impl Conditions {
    fn tests(&self) -> Result<Vec<Test>, String> {
        let mut tests = Vec::new();
        for (operator, keys) in &self.0 {
            if keys.0.is_empty() {
                return Err(format!("{operator} has no condition key"));
            }
            for (name, values) in &keys.0 {
                tests.push(Test::parse(operator, name, values)?);
            }
        }
        Ok(tests)
    }

    pub fn validate(&self) -> Result<(), String> {
        for test in self.tests()? {
            if test.wanted.len() > 1 && matches!(test.wanted[0], Wanted::Missing(_)) {
                return Err("Null takes a single value".into());
            }
        }
        Ok(())
    }

    /// Whether all conditions are met. Fails for a policy that `validate` would
    /// have refused.
    pub fn hold(
        &self,
        request: &RequestContext,
        principal: &str,
        action: &str,
    ) -> Result<bool, String> {
        let tests = self.tests()?;
        Ok(tests
            .iter()
            .all(|test| test.holds(test.key.fact(request, principal, action))))
    }
}

#[cfg(test)]
#[path = "tests/condition.rs"]
mod tests;
