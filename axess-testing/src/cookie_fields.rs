//! The `Cookie` fields a browser may send beside the cookie a server set, as
//! one table for every reader of them.
//!
//! The right answer is the same in every row, and it is the standard's, not
//! the code's: a cookie the server set, sent back unchanged, is there to be
//! read whatever stands beside it. RFC 6265 has a user agent keep the octets
//! it was given and send them back (sections 5.2 and 5.4), so a neighbour
//! set by another application, or by a script, need not be ASCII or fit the
//! grammar servers are asked to keep to. RFC 6265 drops a cookie without a
//! name; its successor's draft (rfc6265bis) keeps it, as browsers do, and
//! sends its bare value. HTTP/2 and HTTP/3 may split one `Cookie` field into several
//! (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1).

/// The `Cookie` fields of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieFields {
    /// What stands beside the cookie, for an assertion message.
    pub name: String,
    /// The value of each `Cookie` field, in the order sent.
    pub fields: Vec<Vec<u8>>,
}

/// What another application on the host may have set.
const NEIGHBOURS: [(&str, &[u8]); 9] = [
    ("a plain cookie", b"theme=dark"),
    ("a value in UTF-8", "theme=caf\u{e9}".as_bytes()),
    ("a value in Latin-1", b"theme=caf\xe9"),
    ("a name in UTF-8", "th\u{e8}me=dark".as_bytes()),
    ("a quoted value", b"theme=\"dark, blue\""),
    ("an equals sign in the value", b"theme=a=b=="),
    ("an empty value", b"theme="),
    ("a cookie without a name", b"dark"),
    ("a nameless cookie in UTF-8", "caf\u{e9}".as_bytes()),
];

/// Every request that carries `cookie`, a `name=value` pair: alone, and with
/// each neighbour before it, after it, and in a field of its own.
#[must_use]
pub fn beside(cookie: &str) -> Vec<CookieFields> {
    let cookie = cookie.as_bytes();
    let mut table = vec![CookieFields {
        name: "alone".into(),
        fields: vec![cookie.to_vec()],
    }];
    for (what, neighbour) in NEIGHBOURS {
        let joined = |pairs: [&[u8]; 2]| vec![pairs.join(&b"; "[..])];
        for (place, fields) in [
            ("before", joined([neighbour, cookie])),
            ("after", joined([cookie, neighbour])),
            (
                "in the field before",
                vec![neighbour.to_vec(), cookie.to_vec()],
            ),
            (
                "in the field after",
                vec![cookie.to_vec(), neighbour.to_vec()],
            ),
        ] {
            table.push(CookieFields {
                name: format!("{what}, {place}"),
                fields,
            });
        }
    }
    table
}
