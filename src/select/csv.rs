//! Reading and writing CSV the way S3 Select describes it.

/// How a CSV file is written. A quote of `\0` stands for none.
#[derive(Debug, Clone)]
pub struct Dialect {
    pub field_delimiter: String,
    pub record_delimiter: String,
    pub quote: char,
    pub escape: char,
}

/// The records of a file, one after the other. Lines that start with the
/// comment character are left out.
pub struct Records<'a> {
    pub rest: &'a str,
    pub dialect: &'a Dialect,
    pub comment: Option<char>,
}

impl Iterator for Records<'_> {
    type Item = Vec<String>;

    fn next(&mut self) -> Option<Vec<String>> {
        let Dialect {
            field_delimiter,
            record_delimiter,
            quote,
            escape,
        } = self.dialect;
        while self.comment.is_some_and(|c| self.rest.starts_with(c)) {
            self.rest = self
                .rest
                .split_once(record_delimiter.as_str())
                .map_or("", |(_, rest)| rest);
        }
        if self.rest.is_empty() {
            return None;
        }

        let mut fields = Vec::new();
        let mut field = String::new();
        let mut in_quotes = false;
        let mut at_field_start = true;
        while let Some(c) = self.rest.chars().next() {
            let after = &self.rest[c.len_utf8()..];
            if in_quotes {
                self.rest = after;
                // An escape character stands for whatever follows. If it is the
                // quote itself, only for another quote.
                if c == *escape && (escape != quote || after.starts_with(*quote)) {
                    if let Some(next) = after.chars().next() {
                        field.push(next);
                        self.rest = &after[next.len_utf8()..];
                    }
                } else if c == *quote {
                    in_quotes = false;
                } else {
                    field.push(c);
                }
                continue;
            }
            // The record delimiter is tested first: where one delimiter is a
            // prefix of the other, ending the record is the safer reading.
            if let Some(rest) = self.rest.strip_prefix(record_delimiter.as_str()) {
                self.rest = rest;
                break;
            }
            if let Some(rest) = self.rest.strip_prefix(field_delimiter.as_str()) {
                self.rest = rest;
                fields.push(std::mem::take(&mut field));
                at_field_start = true;
                continue;
            }
            self.rest = after;
            if at_field_start && c == *quote {
                in_quotes = true;
            } else {
                field.push(c);
            }
            at_field_start = false;
        }
        fields.push(field);
        Some(fields)
    }
}

impl Dialect {
    /// Appends a record. Unless they are quoted `always`, only those fields get
    /// quotes that need them.
    pub fn write(&self, fields: &[String], always: bool, out: &mut String) {
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push_str(&self.field_delimiter);
            }
            let needs_quotes = field.contains([self.quote, '\n', '\r'])
                || field.contains(&self.field_delimiter)
                || field.contains(&self.record_delimiter);
            if !always && !needs_quotes {
                out.push_str(field);
                continue;
            }
            out.push(self.quote);
            for c in field.chars() {
                if c == self.quote || c == self.escape {
                    out.push(self.escape);
                }
                out.push(c);
            }
            out.push(self.quote);
        }
        out.push_str(&self.record_delimiter);
    }
}
