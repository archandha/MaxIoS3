//! SelectObjectContent: reads the request, runs the query and wraps the result
//! in the event stream the clients expect.

use super::multipart::resolve_xml_ref;
use crate::select::{csv::Dialect, run, sql::Query, Format, Header, Input, SelectError};
use crate::{AppState, S3Error, S3ErrorCode};
use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use quick_xml::events::Event;
use std::collections::HashMap;

impl From<SelectError> for S3Error {
    fn from(e: SelectError) -> Self {
        S3Error::new(e.code, e.message, StatusCode::BAD_REQUEST)
    }
}

fn malformed(message: impl std::fmt::Display) -> S3Error {
    S3Error::new(
        S3ErrorCode::MalformedXML,
        format!("The request is not valid: {message}"),
        StatusCode::BAD_REQUEST,
    )
}

/// The texts of a request by the path of their element, without the root. An
/// empty element is there with an empty text.
///
/// Nothing is trimmed: a tab or a line break is a valid delimiter.
fn elements(xml: &str) -> Result<HashMap<String, String>, S3Error> {
    let mut found = HashMap::new();
    let mut path: Vec<String> = Vec::new();
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut open = |path: &[String]| {
        if path.len() > 10 {
            return Err(malformed("too many levels"));
        }
        match found.insert(path[1..].join("/"), String::new()) {
            Some(_) => Err(malformed(format!("{} is there twice", path.join("/")))),
            None => Ok(()),
        }
    };
    let mut texts: Vec<(String, String)> = Vec::new();
    loop {
        match reader.read_event().map_err(malformed)? {
            Event::Start(e) => {
                path.push(e.name().as_ref().to_string());
                open(&path)?;
            }
            Event::Empty(e) => {
                path.push(e.name().as_ref().to_string());
                open(&path)?;
                path.pop();
            }
            Event::End(_) => {
                path.pop();
            }
            // An entity such as &gt; splits a text into several events.
            Event::Text(e) if !path.is_empty() => {
                texts.push((path[1..].join("/"), e.xml10_content().to_string()));
            }
            Event::GeneralRef(e) if !path.is_empty() => {
                let text = resolve_xml_ref(&e).ok_or_else(|| malformed("unknown entity"))?;
                texts.push((path[1..].join("/"), text));
            }
            Event::CData(_) => return Err(malformed("CDATA is not supported")),
            Event::Eof => break,
            _ => {}
        }
    }
    if !path.is_empty() || found.is_empty() {
        return Err(malformed("it is not complete"));
    }
    for (path, text) in texts {
        found.entry(path).or_default().push_str(&text);
    }
    Ok(found)
}

struct Request {
    query: Query,
    input: Input,
    output: Format,
}

fn parse_request(xml: &str) -> Result<Request, S3Error> {
    let mut found = elements(xml)?;
    const KNOWN: [&str; 24] = [
        "",
        "Expression",
        "ExpressionType",
        "RequestProgress",
        "RequestProgress/Enabled",
        "InputSerialization",
        "InputSerialization/CompressionType",
        "InputSerialization/CSV",
        "InputSerialization/CSV/FileHeaderInfo",
        "InputSerialization/CSV/FieldDelimiter",
        "InputSerialization/CSV/RecordDelimiter",
        "InputSerialization/CSV/QuoteCharacter",
        "InputSerialization/CSV/QuoteEscapeCharacter",
        "InputSerialization/CSV/Comments",
        // Quoted fields may always contain it.
        "InputSerialization/CSV/AllowQuotedRecordDelimiter",
        "OutputSerialization",
        "OutputSerialization/CSV",
        "OutputSerialization/CSV/QuoteFields",
        "OutputSerialization/CSV/FieldDelimiter",
        "OutputSerialization/CSV/RecordDelimiter",
        "OutputSerialization/CSV/QuoteCharacter",
        "OutputSerialization/CSV/QuoteEscapeCharacter",
        "OutputSerialization/JSON",
        "OutputSerialization/JSON/RecordDelimiter",
    ];
    if let Some(unknown) = found.keys().find(|path| !KNOWN.contains(&path.as_str())) {
        return Err(S3Error::new(
            S3ErrorCode::NotImplemented,
            format!("{unknown} is not supported"),
            StatusCode::NOT_IMPLEMENTED,
        ));
    }
    let invalid = |name: &str, value: &str| {
        S3Error::new(
            S3ErrorCode::InvalidRequestParameter,
            format!("The value of {name} is not valid: {value}"),
            StatusCode::BAD_REQUEST,
        )
    };
    let json = found.contains_key("OutputSerialization/JSON");
    if json && found.contains_key("OutputSerialization/CSV") {
        return Err(malformed("only one output format is possible"));
    }

    // One of the given words, the first being the default.
    let mut choice = |name: &str, words: &[&'static str]| {
        let value = found.remove(name).unwrap_or_default();
        let value = value.trim();
        if value.is_empty() {
            return Ok(words[0]);
        }
        let known = words.iter().find(|word| word.eq_ignore_ascii_case(value));
        known.copied().ok_or_else(|| invalid(name, value))
    };
    choice("ExpressionType", &["SQL"])?;
    choice("InputSerialization/CompressionType", &["NONE"])?;
    let header = match choice(
        "InputSerialization/CSV/FileHeaderInfo",
        &["NONE", "IGNORE", "USE"],
    )? {
        "USE" => Header::Use,
        "IGNORE" => Header::Ignore,
        _ => Header::None,
    };
    let quote_fields = "OutputSerialization/CSV/QuoteFields";
    let always_quote = choice(quote_fields, &["ASNEEDED", "ALWAYS"])? == "ALWAYS";

    // A single character. S3 takes an empty element for a zero byte.
    let character = |name: &str, default: char| match found.get(name) {
        None => Ok(default),
        Some(value) => {
            let mut chars = value.chars();
            match (chars.next(), chars.next()) {
                (None, _) => Ok('\0'),
                (Some(c), None) => Ok(c),
                _ => Err(invalid(name, value)),
            }
        }
    };
    let delimiter = |name: &str, default: &str| match found.get(name) {
        Some(value) if !value.is_empty() => value.clone(),
        _ => default.to_string(),
    };
    let dialect = |side: &str| {
        Ok::<_, S3Error>(Dialect {
            field_delimiter: delimiter(&format!("{side}/CSV/FieldDelimiter"), ","),
            record_delimiter: delimiter(&format!("{side}/CSV/RecordDelimiter"), "\n"),
            quote: character(&format!("{side}/CSV/QuoteCharacter"), '"')?,
            escape: character(&format!("{side}/CSV/QuoteEscapeCharacter"), '"')?,
        })
    };
    let comment = character("InputSerialization/CSV/Comments", '#')?;
    Ok(Request {
        query: Query::parse(found.get("Expression").map_or("", String::as_str))?,
        input: Input {
            dialect: dialect("InputSerialization")?,
            header,
            comment: (comment != '\0').then_some(comment),
        },
        output: match json {
            true => Format::Json {
                record_delimiter: delimiter("OutputSerialization/JSON/RecordDelimiter", "\n"),
            },
            false => Format::Csv {
                dialect: dialect("OutputSerialization")?,
                always_quote,
            },
        },
    })
}

/// Handler for POST /bucket/key?select — S3 Select Object Content
///
/// The caller has checked that the object may be read.
pub(super) async fn select_object_content(
    bucket: &str,
    key: &str,
    state: &AppState,
    body: axum::body::Body,
    signed_hash: &str,
) -> Result<Response, S3Error> {
    let body = super::read_signed_body(body, 1024 * 1024, signed_hash).await?;
    let request = parse_request(std::str::from_utf8(&body).map_err(malformed)?)?;

    let object = state.storage.get(bucket, key).await.map_err(|_| {
        S3Error::new(
            S3ErrorCode::NoSuchKey,
            "Object not found",
            StatusCode::NOT_FOUND,
        )
    })?;
    let object = axum::body::to_bytes(object, usize::MAX)
        .await
        .map_err(S3Error::internal)?;
    let scanned = object.len();

    // A large object keeps a processor busy for a while.
    let records = tokio::task::spawn_blocking(move || {
        let data = std::str::from_utf8(&object).map_err(|_| {
            SelectError::new(
                S3ErrorCode::InvalidTextEncoding,
                "Invalid encoding type. Only UTF-8 encoding is supported",
            )
        })?;
        run(data, &request.query, &request.input, &request.output)
    })
    .await
    .map_err(S3Error::internal)??;

    let mut stream = Vec::with_capacity(records.len() + 1024);
    let event = |kind, content_type: Option<&'static str>| {
        let mut headers = vec![(":message-type", "event"), (":event-type", kind)];
        headers.extend(content_type.map(|t| (":content-type", t)));
        headers
    };
    // Clients limit the size of a message.
    for part in records.as_bytes().chunks(128 * 1024) {
        let headers = event("Records", Some("application/octet-stream"));
        stream.extend(encode_event_message(&headers, part));
    }
    let stats = format!(
        "<Stats><BytesScanned>{scanned}</BytesScanned><BytesProcessed>{scanned}</BytesProcessed>\
         <BytesReturned>{}</BytesReturned></Stats>",
        records.len()
    );
    // The parser of minio-js insists on text/xml.
    stream.extend(encode_event_message(
        &event("Stats", Some("text/xml")),
        stats.as_bytes(),
    ));
    stream.extend(encode_event_message(&event("End", None), &[]));
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], stream).into_response())
}

/// Encode a single AWS Event Stream message.
/// Format: [total_len:4BE][headers_len:4BE][prelude_crc32:4BE][headers][payload][msg_crc32:4BE]
/// Header entry: [name_len:1][name_bytes][type:1=7 for string][value_len:2BE][value_bytes]
/// Header names must include the ":" prefix (e.g., ":message-type").
fn encode_event_message(event_headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut hdr_bytes: Vec<u8> = Vec::new();
    for (name, val) in event_headers {
        let nb = name.as_bytes();
        let vb = val.as_bytes();
        hdr_bytes.push(nb.len() as u8);
        hdr_bytes.extend_from_slice(nb);
        hdr_bytes.push(7u8); // string value type
        hdr_bytes.extend_from_slice(&(vb.len() as u16).to_be_bytes());
        hdr_bytes.extend_from_slice(vb);
    }
    let total_len = 4 + 4 + 4 + hdr_bytes.len() + payload.len() + 4;
    let mut prelude = Vec::with_capacity(8);
    prelude.extend_from_slice(&(total_len as u32).to_be_bytes());
    prelude.extend_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&prelude);
    let mut msg = Vec::with_capacity(total_len);
    msg.extend_from_slice(&prelude);
    msg.extend_from_slice(&prelude_crc.to_be_bytes());
    msg.extend_from_slice(&hdr_bytes);
    msg.extend_from_slice(payload);
    let msg_crc = crc32fast::hash(&msg);
    msg.extend_from_slice(&msg_crc.to_be_bytes());
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(expression: &str, input: &str, output: &str) -> Result<Request, S3Error> {
        parse_request(&format!(
            "<SelectObjectContentRequest xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">
               <Expression>{expression}</Expression><ExpressionType>SQL</ExpressionType>
               <InputSerialization><CompressionType>NONE</CompressionType>{input}</InputSerialization>
               <OutputSerialization>{output}</OutputSerialization>
             </SelectObjectContentRequest>"
        ))
    }

    fn select(data: &str, expression: &str, input: &str, output: &str) -> String {
        let r = request(expression, input, output).unwrap_or_else(|e| panic!("{e:?}"));
        run(data, &r.query, &r.input, &r.output).unwrap()
    }

    /// Regressions: a delimiter that was spelled out was appended to the
    /// default, one of white space was trimmed away, and an entity cut off the
    /// rest of the expression.
    #[test]
    fn texts_arrive_as_they_were_sent() {
        let all = "\n  select * from S3Object\n";
        let csv = |fields: &str| format!("<CSV>{fields}</CSV>");
        let delimiter = |d: &str| csv(&format!("<FieldDelimiter>{d}</FieldDelimiter>"));
        assert_eq!(select("a,b\n", all, &delimiter(","), "<CSV/>"), "a,b\n");
        assert_eq!(select("a\tb\n", all, &delimiter("\t"), "<CSV/>"), "a,b\n");
        assert_eq!(select("a\tb\n", all, &delimiter("&#9;"), "<CSV/>"), "a,b\n");
        assert_eq!(
            select("a,b\n", all, "<CSV/>", &delimiter("&amp;&amp;")),
            "a&&b\n"
        );
        let sql = "select _2 from S3Object where _1 &gt; 5 and _2 &lt;&gt; 'x &amp; y'";
        assert_eq!(
            select("9,x & y\n9,b\n1,c\n", sql, "<CSV/>", "<CSV/>"),
            "b\n"
        );
    }

    #[test]
    fn options_are_applied() {
        let all = "select * from S3Object";
        let input = "<CSV><FileHeaderInfo>Use</FileHeaderInfo><QuoteCharacter></QuoteCharacter><Comments>%</Comments></CSV>";
        let json = "<JSON><RecordDelimiter>;</RecordDelimiter></JSON>";
        assert_eq!(
            select("a\n%b\n\"#c\"\n", all, input, json),
            r##"{"a":"\"#c\""};"##
        );
        let output =
            "<CSV><QuoteFields>ALWAYS</QuoteFields><QuoteCharacter>'</QuoteCharacter></CSV>";
        assert_eq!(select("a,b\n", all, "", output), "'a','b'\n");
    }

    /// Regression: they were ignored, and a JSON file was read as CSV.
    #[test]
    fn options_that_are_not_supported_are_refused() {
        let all = "select * from S3Object";
        for input in [
            "<JSON><Type>LINES</Type></JSON>",
            "<Parquet/>",
            "<CSV><Unknown>1</Unknown></CSV>",
            "<CSV><FileHeaderInfo>MAYBE</FileHeaderInfo></CSV>",
            "<CSV><QuoteCharacter>\"\"</QuoteCharacter></CSV>",
            "<CSV/><CSV/>",
            "<CSV>&unknown;</CSV>",
            "<CSV>",
        ] {
            assert!(request(all, input, "<CSV/>").is_err(), "{input}");
        }
        assert!(request(all, "<CSV/>", "<CSV/><JSON/>").is_err());
        assert!(parse_request("").is_err() && parse_request("text").is_err());
        let gzip = "<R><Expression>select * from S3Object</Expression><InputSerialization><CompressionType>GZIP</CompressionType></InputSerialization></R>";
        assert!(parse_request(gzip).is_err());
        assert!(parse_request(&gzip.replace("GZIP", "none")).is_ok());
    }
}
