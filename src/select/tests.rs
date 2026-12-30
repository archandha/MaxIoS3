use super::*;

fn dialect(quote: char, escape: char) -> Dialect {
    Dialect {
        field_delimiter: ",".into(),
        record_delimiter: "\n".into(),
        quote,
        escape,
    }
}

fn input(header: Header) -> Input {
    Input {
        dialect: dialect('"', '"'),
        header,
        comment: Some('#'),
    }
}

fn csv() -> Format {
    Format::Csv {
        dialect: dialect('"', '"'),
        always_quote: false,
    }
}

fn try_select(data: &str, sql: &str, header: Header) -> Result<String, SelectError> {
    run(data, &Query::parse(sql)?, &input(header), &csv())
}

fn select(data: &str, sql: &str) -> String {
    try_select(data, sql, Header::Use).unwrap_or_else(|e| panic!("{sql}: {e:?}"))
}

fn records(data: &str, dialect: &Dialect) -> Vec<Vec<String>> {
    Records {
        rest: data,
        dialect,
        comment: None,
    }
    .collect()
}

/// The numbers of the rows a condition selects.
fn rows(condition: &str) -> String {
    const DATA: &str = "id,n,name\n1,3,John\n2,10,Elliot\n3,5.5,Yves\n4,,\n5,abc,100%\n6\n";
    let sql = format!("SELECT id FROM S3Object s WHERE {condition}");
    select(DATA, &sql).replace('\n', "")
}

/// Regression: only `=` and AND were known. `n > 5` selected all rows, and OR
/// none.
#[test]
fn conditions_select_the_right_rows() {
    for (condition, expected) in [
        ("n > 5", "23"),
        ("n >= 5.5", "23"),
        ("5 > n", "1"),
        ("n < 5", "1"),
        ("n <= 3", "1"),
        ("n = 10.0", "2"),
        ("n <> 3", "2345"),
        ("n != 3", "2345"),
        // Texts are compared as texts.
        ("n > '5'", "35"),
        ("id = 1 OR id = 3", "13"),
        ("id = 1 or id = 2 and n = 3", "1"),
        ("(id = 1 OR id = 2) AND n = 10", "2"),
        ("NOT id = 1", "23456"),
        ("NOT (id = 1 OR id > 3)", "23"),
        ("NOT NOT id = 1", "1"),
        ("id BETWEEN 2 AND 4 AND n > 6", "2"),
        ("id NOT BETWEEN 2 AND 5", "16"),
        ("id IN (1, 3, '5')", "135"),
        ("id NOT IN (1, 3)", "2456"),
        ("name LIKE '_ves'", "3"),
        ("name LIKE 'Ell%t'", "2"),
        ("name LIKE '%'", "12345"),
        ("name NOT LIKE '%o%'", "345"),
        ("name LIKE '%!%' ESCAPE '!'", "5"),
        ("name IS NULL", "6"),
        ("name IS NOT NULL", "12345"),
        ("true AND s.id = 1", "1"),
        ("false OR NOT false", "123456"),
        ("CAST(id AS INT) >= CAST('5' AS INTEGER)", "56"),
        ("id = -1 OR id = +2", "2"),
    ] {
        assert_eq!(rows(condition), expected, "{condition}");
    }
}

/// A comparison with NULL is unknown, and so is its opposite.
#[test]
fn unknown_is_neither_true_nor_false() {
    for (condition, expected) in [
        ("name = 'John'", "1"),
        ("NOT name = 'John'", "2345"),
        ("name = NULL", ""),
        ("NOT (name = NULL)", ""),
        ("name = NULL OR id = 1", "1"),
        ("NOT (n > 5)", "1"),
        ("id NOT IN (1, NULL)", ""),
    ] {
        assert_eq!(rows(condition), expected, "{condition}");
    }
}

#[test]
fn long_numbers_are_compared_exactly() {
    let data = "id\n9007199254740992\n9007199254740993\n";
    let found = select(data, "SELECT * FROM S3Object WHERE id = 9007199254740993");
    assert_eq!(found, "9007199254740993\n");
    // Rust reads these as numbers.
    let data = "v\ninf\nNaN\ninfinity\n1e999\n1e3\n";
    let found = select(data, "SELECT * FROM S3Object WHERE v > 0");
    assert_eq!(found, "1e3\n");
}

#[test]
fn columns_are_found_by_name_or_number() {
    let data = "Year,make,make\n1997,Ford,x\n1999\n";
    let all = "1997,Ford,x\n1999\n";
    for (list, expected) in [
        ("*", all),
        ("s.*", all),
        ("YEAR", "1997\n1999\n"),
        ("s.\"Year\"", "1997\n1999\n"),
        ("S3Object.year", "1997\n1999\n"),
        // A missing field must not move the others.
        ("make, year", "Ford,1997\n,1999\n"),
        ("_3, _1", "x,1997\n,1999\n"),
        (
            "year AS y, 'a,b' text, 1.50, null, year > 1998",
            "1997,\"a,b\",1.5,,false\n1999,\"a,b\",1.5,,true\n",
        ),
    ] {
        let sql = format!("SELECT {list} FROM S3Object AS s");
        assert_eq!(select(data, &sql), expected, "{list}");
    }
    let sql = "select _2 from s3object";
    assert_eq!(
        try_select("a,b\nc,d\n", sql, Header::None).unwrap(),
        "b\nd\n"
    );
    assert_eq!(
        try_select("a,b\nc,d\n", sql, Header::Ignore).unwrap(),
        "d\n"
    );
}

#[test]
fn limit_counts_the_selected_rows() {
    let data = "a\n1\n2\n3\n4\n";
    let get = |rest: &str| select(data, &format!("SELECT * FROM S3Object {rest}"));
    assert_eq!(get("WHERE a > 1 LIMIT 2"), "2\n3\n");
    assert_eq!(get("LIMIT 0"), "");
    assert_eq!(get("LIMIT 9"), "1\n2\n3\n4\n");
}

#[test]
fn what_is_not_supported_is_refused() {
    use S3ErrorCode::*;
    let nested = format!("SELECT * FROM S3Object WHERE {}a=1", "(".repeat(100_000));
    let nots = format!("SELECT * FROM S3Object WHERE {} a=1", "NOT ".repeat(50_000));
    let long = format!("SELECT * FROM S3Object WHERE a='{}'", "x".repeat(300_000));
    for (sql, code) in [
        ("", ParseSelectFailure),
        ("SELECT", ParseSelectFailure),
        ("SELECT FROM S3Object", ParseSelectFailure),
        ("DELETE FROM S3Object", ParseSelectFailure),
        ("SELECT * FROM other", ParseSelectFailure),
        ("SELECT x.a FROM S3Object s", ParseSelectFailure),
        ("SELECT COUNT(*) FROM S3Object", ParseSelectFailure),
        ("SELECT a, s.* FROM S3Object s", MissingHeaders),
        ("SELECT a + 1 FROM S3Object", ParseSelectFailure),
        ("SELECT * FROM S3Object[*].a", ParseSelectFailure),
        ("SELECT * FROM S3Object ORDER BY a", ParseSelectFailure),
        ("SELECT * FROM S3Object WHERE", ParseSelectFailure),
        ("SELECT * FROM S3Object WHERE a", ParseSelectFailure),
        (
            "SELECT * FROM S3Object WHERE a AND b = 1",
            ParseSelectFailure,
        ),
        ("SELECT * FROM S3Object WHERE a = 1 = 1", ParseSelectFailure),
        ("SELECT * FROM S3Object WHERE a = 'x", ParseSelectFailure),
        ("SELECT * FROM S3Object WHERE a = 5x", ParseSelectFailure),
        ("SELECT * FROM S3Object WHERE a NOT = 5", ParseSelectFailure),
        (
            "SELECT * FROM S3Object WHERE a IS MISSING",
            ParseSelectFailure,
        ),
        (
            "SELECT * FROM S3Object WHERE a LIKE 'x!' ESCAPE '!'",
            ParseSelectFailure,
        ),
        ("SELECT * FROM S3Object WHERE a = 1; x", ParseSelectFailure),
        ("SELECT * FROM S3Object LIMIT -1", ParseSelectFailure),
        ("SELECT * FROM S3Object LIMIT 1.5", ParseSelectFailure),
        ("SELECT * FROM S3Object WHERE nope = 1", MissingHeaders),
        ("SELECT _0 FROM S3Object", MissingHeaders),
        ("SELECT CAST(a AS INT) FROM S3Object", CastFailed),
        (
            "SELECT CAST(a AS TIMESTAMP) FROM S3Object",
            ParseSelectFailure,
        ),
        ("SELECTß* FROM S3Object", ParseSelectFailure),
        (&nested, ParseSelectFailure),
        (&nots, ParseSelectFailure),
        (&long, ExpressionTooLong),
    ] {
        let short: String = sql.chars().take(70).collect();
        match try_select("a,b\nx,2\n", sql, Header::Use) {
            Ok(out) => panic!("{short} was accepted: {out}"),
            Err(e) => assert_eq!(format!("{:?}", e.code), format!("{code:?}"), "{short}"),
        }
    }
    let chain = format!("a = 'x'{}", " OR a = 'y'".repeat(20_000));
    let sql = format!("SELECT b FROM S3Object WHERE {chain}");
    assert_eq!(select("a,b\nx,2\n", &sql), "2\n");
}

#[test]
fn letters_outside_ascii_are_no_problem() {
    let data = "ß,größe\nß,1\nx,2\n";
    assert_eq!(
        select(data, "SELECT größe FROM S3Object ŉ WHERE ŉ.ß = 'ß'"),
        "1\n"
    );
    assert_eq!(
        select(data, "SELECT größe FROM S3Object WHERE ß LIKE '_'"),
        "1\n2\n"
    );
}

// ── CSV ───────────────────────────────────────────────────────────────────────

/// The document of minio-java's `selectObjectContent()` test. The fourth record
/// has a newline inside a quoted field.
const MINT_CSV: &str = "1997,Ford,E350,\"ac, abs, moon\",3000.00\n\
     1999,Chevy,\"Venture \"\"Extended Edition\"\"\",,4900.00\n\
     1999,Chevy,\"Venture \"\"Extended Edition, Very Large\"\"\",,5000.00\n\
     1996,Jeep,Grand Cherokee,\"MUST SELL!\n\
     air, moon roof, loaded\",4799.00\n";

#[test]
fn select_star_returns_the_file_as_it_is() {
    let out = try_select(MINT_CSV, "select * from S3Object", Header::None).unwrap();
    assert_eq!(out, MINT_CSV);
    let out = try_select(
        MINT_CSV,
        "select _4 from S3Object where _1 = 1996",
        Header::None,
    );
    assert_eq!(out.unwrap(), "\"MUST SELL!\nair, moon roof, loaded\"\n");
}

#[test]
fn quotes_and_escapes_are_read() {
    // Partly from Mint's s3select suite.
    for (quote, escape, data, expected) in [
        ('"', '"', "a,\"b, c\",d", vec!["a", "b, c", "d"]),
        ('"', '"', "a, b ,c", vec!["a", " b ", "c"]),
        ('"', '"', "a,,", vec!["a", "", ""]),
        ('"', '"', "\"\"\"\"\"\"", vec!["\"\""]),
        ('"', '"', "A\",B", vec!["A\"", "B"]),
        ('"', '"', "A\"\",B", vec!["A\"\"", "B"]),
        ('ع', '"', "عcol1ع,عcol2ع", vec!["col1", "col2"]),
        ('\'', '"', "\"col1\",col2", vec!["\"col1\"", "col2"]),
        ('\0', '"', "\"col1\",\"col2\"", vec!["\"col1\"", "\"col2\""]),
        ('"', '\\', "A\\B,C", vec!["A\\B", "C"]),
        ('"', '\\', "\"A\\B\",\"CD\"", vec!["AB", "CD"]),
        ('"', '\\', "\"A\\,\",\"CD\"", vec!["A,", "CD"]),
        ('"', '\\', "\"A\\\"\",\"\\\"B\"", vec!["A\"", "\"B"]),
        ('"', '\\', "\"A\\", vec!["A"]),
    ] {
        assert_eq!(records(data, &dialect(quote, escape)), [expected], "{data}");
    }
    let mut other = dialect('"', '"');
    (other.field_delimiter, other.record_delimiter) = ("╦".into(), ";".into());
    assert_eq!(records("a╦b;\"c;\"╦d;", &other), [["a", "b"], ["c;", "d"]]);
}

#[test]
fn only_empty_lines_and_comments_are_left_out() {
    let data = "#c,d\na,b\n\n,\n# 1,2\n3,#4\n\"#5\",6\n";
    assert_eq!(select(data, "SELECT * FROM S3Object"), ",\n3,#4\n#5,6\n");
    assert_eq!(select("", "SELECT a FROM S3Object"), "");
}

#[test]
fn fields_are_quoted_as_asked() {
    let write = |quote, escape, always, field: &str| {
        let mut out = String::new();
        dialect(quote, escape).write(&[field.into(), "x".into()], always, &mut out);
        out
    };
    assert_eq!(write('"', '"', false, "abc"), "abc,x\n");
    assert_eq!(write('"', '"', false, "a, \"b\""), "\"a, \"\"b\"\"\",x\n");
    assert_eq!(write('"', '"', false, "a\nb"), "\"a\nb\",x\n");
    assert_eq!(write('\'', '\\', true, "col'1"), "'col\\'1','x'\n");
    assert_eq!(write('\0', '"', true, "a"), "\0a\0,\0x\0\n");
}

#[test]
fn json_has_the_names_of_the_columns() {
    let json = Format::Json {
        record_delimiter: ";".into(),
    };
    let get = |sql: &str, header| {
        let query = Query::parse(sql).unwrap();
        run("a,b\n\"1\"\"\",ü\n2\n", &query, &input(header), &json).unwrap()
    };
    let all = "SELECT * FROM S3Object";
    assert_eq!(get(all, Header::Use), r#"{"a":"1\"","b":"ü"};{"a":"2"};"#);
    assert_eq!(
        get(all, Header::Ignore),
        r#"{"_1":"1\"","_2":"ü"};{"_1":"2"};"#
    );
    assert_eq!(
        get("SELECT B, _1, a AS x, 5, a = 2 FROM S3Object", Header::Use),
        r#"{"b":"ü","a":"1\"","x":"1\"","_4":5,"_5":false};{"b":null,"a":"2","x":"2","_4":5,"_5":true};"#
    );
}
