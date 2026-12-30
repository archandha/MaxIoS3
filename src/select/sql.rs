//! The SQL of S3 Select: a parser and the evaluation of one row.
//!
//! Whatever is not supported is an error. An ignored condition would return
//! wrong rows without anybody noticing.

use super::SelectError;
use crate::S3ErrorCode;
use std::borrow::Cow;
use std::cmp::Ordering;

/// Nested parentheses and the like. Each level takes stack space.
const MAX_DEPTH: usize = 50;
/// The limit of S3.
const MAX_LENGTH: usize = 256 * 1024;

#[derive(Debug)]
pub struct Query {
    /// `None` stands for `*`.
    pub columns: Option<Vec<Output>>,
    pub filter: Option<Expr>,
    pub limit: Option<u64>,
    /// The columns the expressions refer to by their position in this list.
    pub names: Vec<Name>,
}

#[derive(Debug)]
pub struct Output {
    pub value: Expr,
    pub alias: Option<String>,
}

/// A column name. Only in double quotes its case matters.
#[derive(Debug, Clone, PartialEq)]
pub struct Name {
    pub text: String,
    pub quoted: bool,
}

#[derive(Debug)]
pub enum Expr {
    Literal(Value<'static>),
    Column(usize),
    Cast(Box<Expr>, Type),
    Not(Box<Expr>),
    // Lists rather than pairs, so that a long chain is not a deep tree.
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Compare(Box<Expr>, Comparison, Box<Expr>),
    Between(Box<[Expr; 3]>),
    In(Box<Expr>, Vec<Expr>),
    Like(Box<[Expr; 2]>, Option<char>),
    IsNull(Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Comparison {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Type {
    Integer,
    Number,
    Text,
    Bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Null,
    Bool(bool),
    /// Whole numbers are exact, however long: they are often ids.
    Integer(i128),
    Float(f64),
    Text(Cow<'a, str>),
}

/// The fields of a row, and where to find each of `Query::names` in it.
pub struct Row<'a> {
    pub fields: &'a [String],
    pub positions: &'a [usize],
}

fn syntax(message: impl Into<String>) -> SelectError {
    SelectError::new(S3ErrorCode::ParseSelectFailure, message)
}

// ── Tokens ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
    Text(String),
    Number(Value<'static>),
    Symbol(&'static str),
}

impl std::fmt::Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Token::Word(word) => write!(f, "{word}"),
            Token::Quoted(name) => write!(f, "\"{name}\""),
            Token::Text(text) => write!(f, "'{text}'"),
            Token::Number(number) => write!(f, "{number}"),
            Token::Symbol(symbol) => write!(f, "{symbol}"),
        }
    }
}

fn tokenize(text: &str) -> Result<Vec<Token>, SelectError> {
    // The longer symbols first.
    const SYMBOLS: [&str; 14] = [
        "<=", ">=", "<>", "!=", "=", "<", ">", "(", ")", ",", ".", "*", "-", "+",
    ];
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        if first.is_whitespace() {
            rest = &rest[first.len_utf8()..];
        } else if first == '\'' || first == '"' {
            let (content, after) = quoted(rest, first)?;
            tokens.push(match first {
                '"' => Token::Quoted(content),
                _ => Token::Text(content),
            });
            rest = after;
        } else if first.is_ascii_digit()
            || (first == '.' && rest[1..].starts_with(|c: char| c.is_ascii_digit()))
        {
            let end = number_length(rest);
            let (number, after) = rest.split_at(end);
            if after.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                return Err(syntax(format!("Invalid number near {number}")));
            }
            let number =
                parse_number(number).ok_or_else(|| syntax(format!("Invalid number {number}")))?;
            tokens.push(Token::Number(number));
            rest = after;
        } else if first.is_alphabetic() || first == '_' {
            let end = rest
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            tokens.push(Token::Word(rest[..end].to_string()));
            rest = &rest[end..];
        } else if let Some(symbol) = SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
            tokens.push(Token::Symbol(symbol));
            rest = &rest[symbol.len()..];
        } else {
            return Err(syntax(format!("Unexpected character {first}")));
        }
    }
    Ok(tokens)
}

/// Reads a quoted text, in which a doubled quote stands for itself.
fn quoted(text: &str, quote: char) -> Result<(String, &str), SelectError> {
    let mut content = String::new();
    let mut rest = &text[1..];
    loop {
        let end = rest
            .find(quote)
            .ok_or_else(|| syntax(format!("Missing closing {quote}")))?;
        content.push_str(&rest[..end]);
        rest = &rest[end + 1..];
        match rest.strip_prefix(quote) {
            Some(after) => {
                content.push(quote);
                rest = after;
            }
            None => return Ok((content, rest)),
        }
    }
}

fn number_length(text: &str) -> usize {
    let bytes = text.as_bytes();
    let digits = |from: usize| {
        let run = bytes[from..].iter().take_while(|b| b.is_ascii_digit());
        from + run.count()
    };
    let mut end = digits(0);
    if bytes.get(end) == Some(&b'.') {
        end = digits(end + 1);
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(bytes.get(end + 1), Some(b'+' | b'-')));
        let exponent = digits(end + 1 + sign);
        if exponent > end + 1 + sign {
            end = exponent;
        }
    }
    end
}

/// A number as it is written in data. Not `inf` or `nan`, which Rust accepts.
fn parse_number(text: &str) -> Option<Value<'static>> {
    if let Ok(integer) = text.parse() {
        return Some(Value::Integer(integer));
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b))
    {
        return None;
    }
    let float: f64 = text.parse().ok()?;
    float.is_finite().then_some(Value::Float(float))
}

// ── Parser ────────────────────────────────────────────────────────────────────

const KEYWORDS: [&str; 24] = [
    "SELECT", "FROM", "WHERE", "LIMIT", "AS", "AND", "OR", "NOT", "IN", "LIKE", "ESCAPE",
    "BETWEEN", "IS", "NULL", "MISSING", "TRUE", "FALSE", "CAST", "GROUP", "ORDER", "BY", "HAVING",
    "DISTINCT", "JOIN",
];

fn is_keyword(word: &str) -> bool {
    KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(word))
}

struct Parser {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
    names: Vec<Name>,
    /// Names in front of a dot, which must all mean the one table.
    tables: Vec<String>,
    depth: usize,
}

impl Query {
    pub fn parse(text: &str) -> Result<Self, SelectError> {
        if text.len() > MAX_LENGTH {
            return Err(SelectError::new(
                S3ErrorCode::ExpressionTooLong,
                "The SQL expression is too long: the maximum is 256 KB",
            ));
        }
        let mut parser = Parser {
            tokens: tokenize(text)?.into_iter().peekable(),
            names: Vec::new(),
            tables: Vec::new(),
            depth: 0,
        };
        parser.query()
    }
}

impl Parser {
    fn query(&mut self) -> Result<Query, SelectError> {
        self.expect_word("SELECT")?;
        let columns = self.columns()?;
        self.expect_word("FROM")?;
        match self.tokens.next() {
            Some(Token::Word(table)) if table.eq_ignore_ascii_case("S3Object") => {}
            other => return Err(unexpected(other, "S3Object")),
        }
        let explicit = self.word("AS");
        let alias = match self.name()? {
            None if explicit => return Err(unexpected(self.tokens.next(), "a name after AS")),
            alias => alias,
        };
        let known = |table: &String| {
            table.eq_ignore_ascii_case("S3Object")
                || alias
                    .as_ref()
                    .is_some_and(|a| a.text.eq_ignore_ascii_case(table))
        };
        let filter = match self.word("WHERE") {
            true => Some(self.condition()?),
            false => None,
        };
        let limit = match self.word("LIMIT") {
            false => None,
            true => match self.tokens.next() {
                Some(Token::Number(Value::Integer(n))) => {
                    Some(u64::try_from(n).map_err(|_| syntax("The LIMIT is too large"))?)
                }
                other => return Err(unexpected(other, "a whole number after LIMIT")),
            },
        };
        if let Some(rest) = self.tokens.next() {
            return Err(syntax(format!("Unexpected or unsupported: {rest}")));
        }
        if let Some(table) = self.tables.iter().find(|table| !known(table)) {
            return Err(syntax(format!("Unknown table {table}")));
        }
        Ok(Query {
            columns,
            filter,
            limit,
            names: std::mem::take(&mut self.names),
        })
    }

    /// The list after SELECT, or nothing for `*` and `s.*`.
    fn columns(&mut self) -> Result<Option<Vec<Output>>, SelectError> {
        if self.symbol("*") {
            return Ok(None);
        }
        let mut columns = Vec::new();
        loop {
            let value = self.expression()?;
            if columns.is_empty() && matches!(&value, Expr::Column(i) if self.names[*i].text == "*")
            {
                self.names.pop();
                return Ok(None);
            }
            let explicit = self.word("AS");
            let alias = self.name()?.map(|name| name.text);
            if explicit && alias.is_none() {
                return Err(unexpected(self.tokens.next(), "a name after AS"));
            }
            columns.push(Output { value, alias });
            if !self.symbol(",") {
                return Ok(Some(columns));
            }
        }
    }

    fn condition(&mut self) -> Result<Expr, SelectError> {
        let expression = self.expression()?;
        require_condition(&expression)?;
        Ok(expression)
    }

    /// Everything that can be nested comes through here.
    fn expression(&mut self) -> Result<Expr, SelectError> {
        self.nested(|parser| parser.chain("OR", Expr::Or, |p| p.chain("AND", Expr::And, Self::not)))
    }

    fn nested(
        &mut self,
        parse: impl FnOnce(&mut Self) -> Result<Expr, SelectError>,
    ) -> Result<Expr, SelectError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(syntax("The expression is nested too deeply"));
        }
        let result = parse(self);
        self.depth -= 1;
        result
    }

    fn chain(
        &mut self,
        word: &str,
        build: fn(Vec<Expr>) -> Expr,
        next: impl Fn(&mut Self) -> Result<Expr, SelectError>,
    ) -> Result<Expr, SelectError> {
        let first = next(self)?;
        let mut parts = vec![first];
        while self.word(word) {
            parts.push(next(self)?);
        }
        if parts.len() == 1 {
            return Ok(parts.remove(0));
        }
        parts.iter().try_for_each(require_condition)?;
        Ok(build(parts))
    }

    fn not(&mut self) -> Result<Expr, SelectError> {
        if !self.word("NOT") {
            return self.comparison();
        }
        let inner = self.nested(Self::not)?;
        require_condition(&inner)?;
        Ok(Expr::Not(Box::new(inner)))
    }

    fn comparison(&mut self) -> Result<Expr, SelectError> {
        const OPERATORS: [(&str, Comparison); 7] = [
            ("=", Comparison::Equal),
            ("<>", Comparison::NotEqual),
            ("!=", Comparison::NotEqual),
            ("<=", Comparison::LessOrEqual),
            (">=", Comparison::GreaterOrEqual),
            ("<", Comparison::Less),
            (">", Comparison::Greater),
        ];
        let left = self.operand()?;
        for (symbol, comparison) in OPERATORS {
            if self.symbol(symbol) {
                let right = self.operand()?;
                return Ok(Expr::Compare(Box::new(left), comparison, Box::new(right)));
            }
        }
        if self.word("IS") {
            let negated = self.word("NOT");
            self.expect_word("NULL")?;
            return Ok(negate(negated, Expr::IsNull(Box::new(left))));
        }
        let negated = self.word("NOT");
        let test = if self.word("BETWEEN") {
            let low = self.operand()?;
            self.expect_word("AND")?;
            Expr::Between(Box::new([left, low, self.operand()?]))
        } else if self.word("IN") {
            self.expect_symbol("(")?;
            let mut list = vec![self.operand()?];
            while self.symbol(",") {
                list.push(self.operand()?);
            }
            self.expect_symbol(")")?;
            Expr::In(Box::new(left), list)
        } else if self.word("LIKE") {
            let pattern = self.operand()?;
            let escape = match self.word("ESCAPE") {
                false => None,
                true => match self.tokens.next() {
                    Some(Token::Text(text)) if text.chars().count() == 1 => text.chars().next(),
                    other => return Err(unexpected(other, "one character after ESCAPE")),
                },
            };
            Expr::Like(Box::new([left, pattern]), escape)
        } else if negated {
            return Err(unexpected(self.tokens.next(), "BETWEEN, IN or LIKE"));
        } else {
            return Ok(left);
        };
        Ok(negate(negated, test))
    }

    fn operand(&mut self) -> Result<Expr, SelectError> {
        let word = match self.tokens.next() {
            Some(Token::Text(text)) => return Ok(Expr::Literal(Value::Text(text.into()))),
            Some(Token::Number(number)) => return Ok(Expr::Literal(number)),
            Some(Token::Symbol(sign @ ("-" | "+"))) => {
                let number = match (self.tokens.next(), sign) {
                    (Some(Token::Number(number)), "+") => number,
                    (Some(Token::Number(Value::Integer(n))), _) => Value::Integer(-n),
                    (Some(Token::Number(Value::Float(n))), _) => Value::Float(-n),
                    (other, _) => return Err(unexpected(other, "a number")),
                };
                return Ok(Expr::Literal(number));
            }
            Some(Token::Symbol("(")) => {
                let inner = self.expression()?;
                self.expect_symbol(")")?;
                return Ok(inner);
            }
            Some(Token::Quoted(name)) => return self.column(name, true),
            Some(Token::Word(word)) => word,
            other => return Err(unexpected(other, "a value")),
        };
        match word.to_ascii_uppercase().as_str() {
            "TRUE" => Ok(Expr::Literal(Value::Bool(true))),
            "FALSE" => Ok(Expr::Literal(Value::Bool(false))),
            "NULL" => Ok(Expr::Literal(Value::Null)),
            "CAST" => {
                self.expect_symbol("(")?;
                let value = self.expression()?;
                self.expect_word("AS")?;
                let kind = match self.tokens.next() {
                    Some(Token::Word(name)) => match name.to_ascii_uppercase().as_str() {
                        "INT" | "INTEGER" => Type::Integer,
                        "FLOAT" | "DECIMAL" | "NUMERIC" => Type::Number,
                        "STRING" | "VARCHAR" | "CHAR" => Type::Text,
                        "BOOL" | "BOOLEAN" => Type::Bool,
                        _ => return Err(syntax(format!("Unsupported type {name}"))),
                    },
                    other => return Err(unexpected(other, "a type")),
                };
                self.expect_symbol(")")?;
                Ok(Expr::Cast(Box::new(value), kind))
            }
            _ if is_keyword(&word) => Err(unexpected(Some(Token::Word(word)), "a value")),
            _ if self.tokens.peek() == Some(&Token::Symbol("(")) => {
                Err(syntax(format!("Unsupported function {word}")))
            }
            _ => self.column(word, false),
        }
    }

    fn column(&mut self, first: String, quoted: bool) -> Result<Expr, SelectError> {
        let mut name = Name {
            text: first,
            quoted,
        };
        if self.symbol(".") {
            self.tables.push(name.text);
            name = match self.tokens.next() {
                Some(Token::Word(text)) => Name {
                    text,
                    quoted: false,
                },
                Some(Token::Quoted(text)) => Name { text, quoted: true },
                // Only valid as the whole list, which the caller checks. As a
                // name of a column it cannot be found.
                Some(Token::Symbol("*")) => Name {
                    text: "*".into(),
                    quoted: false,
                },
                other => return Err(unexpected(other, "a column name")),
            };
        }
        let index = match self.names.iter().position(|known| *known == name) {
            Some(index) => index,
            None => {
                self.names.push(name);
                self.names.len() - 1
            }
        };
        Ok(Expr::Column(index))
    }

    // ── Single tokens ─────────────────────────────────────────────────────────

    /// A name that is no keyword, if there is one.
    fn name(&mut self) -> Result<Option<Name>, SelectError> {
        Ok(match self.tokens.peek() {
            Some(Token::Word(word)) if !is_keyword(word) => {
                let text = word.clone();
                self.tokens.next();
                Some(Name {
                    text,
                    quoted: false,
                })
            }
            Some(Token::Quoted(text)) => {
                let text = text.clone();
                self.tokens.next();
                Some(Name { text, quoted: true })
            }
            _ => None,
        })
    }

    fn word(&mut self, word: &str) -> bool {
        self.tokens
            .next_if(|t| matches!(t, Token::Word(w) if w.eq_ignore_ascii_case(word)))
            .is_some()
    }

    fn symbol(&mut self, symbol: &str) -> bool {
        self.tokens
            .next_if(|t| matches!(t, Token::Symbol(s) if *s == symbol))
            .is_some()
    }

    fn expect_word(&mut self, word: &str) -> Result<(), SelectError> {
        match self.word(word) {
            true => Ok(()),
            false => Err(unexpected(self.tokens.next(), word)),
        }
    }

    fn expect_symbol(&mut self, symbol: &str) -> Result<(), SelectError> {
        match self.symbol(symbol) {
            true => Ok(()),
            false => Err(unexpected(self.tokens.next(), symbol)),
        }
    }
}

fn unexpected(token: Option<Token>, expected: &str) -> SelectError {
    match token {
        Some(token) => syntax(format!("Expected {expected}, but found {token}")),
        None => syntax(format!("Expected {expected} at the end")),
    }
}

fn negate(negated: bool, expression: Expr) -> Expr {
    match negated {
        true => Expr::Not(Box::new(expression)),
        false => expression,
    }
}

fn require_condition(expression: &Expr) -> Result<(), SelectError> {
    match expression {
        Expr::Column(_)
        | Expr::Literal(Value::Integer(_) | Value::Float(_) | Value::Text(_))
        | Expr::Cast(_, Type::Integer | Type::Number | Type::Text) => Err(syntax(
            "Expected a condition such as a = 1, but found only a value",
        )),
        _ => Ok(()),
    }
}

// ── Evaluation ────────────────────────────────────────────────────────────────

impl Expr {
    pub fn value<'a>(&'a self, row: &Row<'a>) -> Result<Value<'a>, SelectError> {
        Ok(match self {
            Expr::Literal(value) => value.clone(),
            // A row may be shorter than others.
            Expr::Column(index) => match row.fields.get(row.positions[*index]) {
                Some(field) => Value::Text(Cow::Borrowed(field)),
                None => Value::Null,
            },
            Expr::Cast(value, kind) => value.value(row)?.cast(*kind)?,
            condition => match condition.test(row)? {
                Some(result) => Value::Bool(result),
                None => Value::Null,
            },
        })
    }

    /// Nothing means unknown, as in SQL: a comparison with NULL is neither true
    /// nor false, and neither is its opposite.
    pub fn test(&self, row: &Row) -> Result<Option<bool>, SelectError> {
        Ok(match self {
            Expr::Not(inner) => inner.test(row)?.map(|result| !result),
            Expr::And(parts) => all(parts.iter().map(|part| part.test(row)))?,
            Expr::Or(parts) => any(parts.iter().map(|part| part.test(row)))?,
            Expr::Compare(left, comparison, right) => {
                compare(&left.value(row)?, *comparison, &right.value(row)?)
            }
            Expr::Between(parts) => {
                let [value, low, high] = &**parts;
                let value = value.value(row)?;
                let low = compare(&value, Comparison::GreaterOrEqual, &low.value(row)?);
                let high = compare(&value, Comparison::LessOrEqual, &high.value(row)?);
                all([Ok(low), Ok(high)].into_iter())?
            }
            Expr::In(value, list) => {
                let value = value.value(row)?;
                any(list
                    .iter()
                    .map(|item| Ok(compare(&value, Comparison::Equal, &item.value(row)?))))?
            }
            Expr::Like(parts, escape) => {
                let [value, pattern] = &**parts;
                match (value.value(row)?, pattern.value(row)?) {
                    (Value::Null, _) | (_, Value::Null) => None,
                    (value, pattern) => Some(like(
                        &value.to_string(),
                        &parse_pattern(&pattern.to_string(), *escape)?,
                    )),
                }
            }
            Expr::IsNull(value) => Some(value.value(row)? == Value::Null),
            Expr::Literal(_) | Expr::Column(_) | Expr::Cast(..) => match self.value(row)? {
                Value::Bool(result) => Some(result),
                _ => None,
            },
        })
    }
}

fn all(
    results: impl Iterator<Item = Result<Option<bool>, SelectError>>,
) -> Result<Option<bool>, SelectError> {
    let mut known = Some(true);
    for result in results {
        match result? {
            Some(false) => return Ok(Some(false)),
            Some(true) => {}
            None => known = None,
        }
    }
    Ok(known)
}

fn any(
    results: impl Iterator<Item = Result<Option<bool>, SelectError>>,
) -> Result<Option<bool>, SelectError> {
    let opposite = all(results.map(|result| result.map(|known| known.map(|b| !b))))?;
    Ok(opposite.map(|b| !b))
}

fn compare(left: &Value, comparison: Comparison, right: &Value) -> Option<bool> {
    use Comparison::*;
    if *left == Value::Null || *right == Value::Null {
        return None;
    }
    Some(match (left.order(right), comparison) {
        (Some(order), Equal) => order == Ordering::Equal,
        (Some(order), NotEqual) => order != Ordering::Equal,
        (Some(order), Less) => order == Ordering::Less,
        (Some(order), LessOrEqual) => order != Ordering::Greater,
        (Some(order), Greater) => order == Ordering::Greater,
        (Some(order), GreaterOrEqual) => order != Ordering::Less,
        // 'abc' is certainly not 5, but neither more nor less.
        (None, Equal) => false,
        (None, NotEqual) => true,
        (None, _) => return None,
    })
}

impl Value<'_> {
    /// Fields of a CSV file are texts. Compared with a number, they are read as
    /// one. Between two texts, the order of the characters decides.
    fn order(&self, other: &Value) -> Option<Ordering> {
        use Value::*;
        match (self, other) {
            (Text(a), Text(b)) => Some(a.cmp(b)),
            (Bool(a), Bool(b)) => Some(a.cmp(b)),
            (Integer(a), Integer(b)) => Some(a.cmp(b)),
            (Integer(a), Float(b)) => (*a as f64).partial_cmp(b),
            (Float(a), Integer(b)) => a.partial_cmp(&(*b as f64)),
            (Float(a), Float(b)) => a.partial_cmp(b),
            (Text(a), Integer(_) | Float(_)) => parse_number(a)?.order(other),
            (Text(a), Bool(_)) => parse_bool(a)?.order(other),
            (_, Text(_)) => other.order(self).map(Ordering::reverse),
            _ => None,
        }
    }

    fn cast(self, kind: Type) -> Result<Self, SelectError> {
        let result = match (&self, kind) {
            (Value::Null, _) => Some(Value::Null),
            (_, Type::Text) => Some(Value::Text(self.to_string().into())),
            (Value::Text(text), Type::Integer) => text.parse().ok().map(Value::Integer),
            (Value::Text(text), Type::Number) => parse_number(text),
            (Value::Text(text), Type::Bool) => parse_bool(text),
            (Value::Float(n), Type::Integer) => Some(Value::Integer(n.trunc() as i128)),
            (Value::Integer(_), Type::Integer | Type::Number)
            | (Value::Float(_), Type::Number)
            | (Value::Bool(_), Type::Bool) => Some(self.clone()),
            _ => None,
        };
        result.ok_or_else(|| {
            SelectError::new(
                S3ErrorCode::CastFailed,
                format!("Attempt to convert '{self}' to {kind:?} failed"),
            )
        })
    }
}

fn parse_bool(text: &str) -> Option<Value<'static>> {
    let is = |word: &str| text.eq_ignore_ascii_case(word);
    match (is("true"), is("false")) {
        (false, false) => None,
        (is_true, _) => Some(Value::Bool(is_true)),
    }
}

impl std::fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Null => Ok(()),
            Value::Bool(value) => write!(f, "{value}"),
            Value::Integer(value) => write!(f, "{value}"),
            Value::Float(value) => write!(f, "{value}"),
            Value::Text(value) => write!(f, "{value}"),
        }
    }
}

#[derive(PartialEq)]
enum Pattern {
    Any,
    One,
    Char(char),
}

fn parse_pattern(text: &str, escape: Option<char>) -> Result<Vec<Pattern>, SelectError> {
    let mut pattern = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        pattern.push(match c {
            c if Some(c) == escape => match chars.next() {
                Some(next) if next == '%' || next == '_' || next == c => Pattern::Char(next),
                _ => return Err(syntax("Invalid escape in the pattern of LIKE")),
            },
            '%' => Pattern::Any,
            '_' => Pattern::One,
            c => Pattern::Char(c),
        });
    }
    Ok(pattern)
}

fn like(text: &str, pattern: &[Pattern]) -> bool {
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    // The last %, and how far into the text it reaches.
    let mut any: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(Pattern::Any) => {
                any = Some((p, t));
                p += 1;
            }
            Some(part) if *part == Pattern::One || *part == Pattern::Char(text[t]) => {
                p += 1;
                t += 1;
            }
            _ => match any {
                Some((at, reach)) => {
                    any = Some((at, reach + 1));
                    p = at + 1;
                    t = reach + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|part| *part == Pattern::Any)
}
