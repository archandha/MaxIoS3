//! S3 Select: runs a SQL query over one CSV object.

pub mod csv;
pub mod sql;

use crate::S3ErrorCode;
use csv::{Dialect, Records};
use sql::{Expr, Name, Query, Row, Value};

#[derive(Debug)]
pub struct SelectError {
    pub code: S3ErrorCode,
    pub message: String,
}

impl SelectError {
    pub fn new(code: S3ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// What the first line of a file is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Header {
    /// Data like all others.
    None,
    /// To be left out.
    Ignore,
    /// The names of the columns.
    Use,
}

#[derive(Debug)]
pub struct Input {
    pub dialect: Dialect,
    pub header: Header,
    pub comment: Option<char>,
}

#[derive(Debug)]
pub enum Format {
    Csv {
        dialect: Dialect,
        always_quote: bool,
    },
    Json {
        record_delimiter: String,
    },
}

pub fn run(
    data: &str,
    query: &Query,
    input: &Input,
    output: &Format,
) -> Result<String, SelectError> {
    let mut records = Records {
        rest: data,
        dialect: &input.dialect,
        comment: input.comment,
    }
    // An empty line is no record.
    .filter(|fields| fields.len() > 1 || !fields[0].is_empty());

    let mut header = Vec::new();
    if input.header != Header::None {
        match records.next() {
            Some(first) if input.header == Header::Use => header = first,
            Some(_) => {}
            None => return Ok(String::new()),
        }
    }
    let positions = query
        .names
        .iter()
        .map(|name| find_column(name, &header))
        .collect::<Result<Vec<_>, _>>()?;
    let column_name = |index: usize| match header.get(index) {
        Some(name) => name.clone(),
        None => format!("_{}", index + 1),
    };

    let mut out = String::new();
    let mut left = query.limit.unwrap_or(u64::MAX);
    for fields in records {
        if left == 0 {
            break;
        }
        let row = Row {
            fields: &fields,
            positions: &positions,
        };
        if let Some(filter) = &query.filter {
            if filter.test(&row)? != Some(true) {
                continue;
            }
        }
        left -= 1;
        let values: Vec<Value> = match &query.columns {
            Some(columns) => columns
                .iter()
                .map(|column| column.value.value(&row))
                .collect::<Result<_, _>>()?,
            None => fields.iter().map(|f| Value::Text(f.into())).collect(),
        };
        match output {
            Format::Csv {
                dialect,
                always_quote,
            } => {
                let texts: Vec<String> = values.iter().map(Value::to_string).collect();
                dialect.write(&texts, *always_quote, &mut out);
            }
            Format::Json { record_delimiter } => {
                out.push('{');
                for (i, value) in values.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let name = match query.columns.as_ref().map(|columns| &columns[i]) {
                        None => column_name(i),
                        Some(column) => match (&column.alias, &column.value) {
                            (Some(alias), _) => alias.clone(),
                            (None, Expr::Column(c)) => column_name(positions[*c]),
                            (None, _) => format!("_{}", i + 1),
                        },
                    };
                    out.push_str(&serde_json::Value::from(name).to_string());
                    out.push(':');
                    match value {
                        Value::Null => out.push_str("null"),
                        Value::Text(text) => {
                            out.push_str(&serde_json::Value::from(text.as_ref()).to_string())
                        }
                        other => out.push_str(&other.to_string()),
                    }
                }
                out.push('}');
                out.push_str(record_delimiter);
            }
        }
    }
    Ok(out)
}

/// Finds a column by its name in the header, or as `_1`, `_2` and so on.
fn find_column(name: &Name, header: &[String]) -> Result<usize, SelectError> {
    let exact = header.iter().position(|column| *column == name.text);
    let similar = || {
        header
            .iter()
            .position(|column| !name.quoted && column.eq_ignore_ascii_case(&name.text))
    };
    let numbered = || {
        let number: usize = name.text.strip_prefix('_')?.parse().ok()?;
        number.checked_sub(1)
    };
    exact.or_else(similar).or_else(numbered).ok_or_else(|| {
        SelectError::new(
            S3ErrorCode::MissingHeaders,
            format!("The file has no column {}", name.text),
        )
    })
}

#[cfg(test)]
mod tests;
