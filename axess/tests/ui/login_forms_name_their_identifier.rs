// A login body names its identifier through `LoginIdentified`: a map, a
// JSON value and raw bytes have no impl; the identifier is an
// `Option<Cow<str>>`; `fold` has no receiver and is required, also in a
// wrapper that forwards the identifier.
use axess::{LimitedLogin, LoginIdentified};
use axum::body::Bytes;
use axum::{Form, Json};
use std::borrow::Cow;
use std::collections::HashMap;

async fn json_map(_: LimitedLogin<Json<HashMap<String, String>>>) {}
async fn form_map(_: LimitedLogin<Form<HashMap<String, String>>>) {}
async fn json_value(_: LimitedLogin<Json<serde_json::Value>>) {}
async fn bytes(_: LimitedLogin<Bytes>) {}

struct BorrowedStr(String);
impl LoginIdentified for BorrowedStr {
    fn login_identifier(&self) -> Option<&str> {
        Some(&self.0)
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

struct ReadsTheRawText(String);
impl LoginIdentified for ReadsTheRawText {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.0))
    }
    fn fold(&self, normalised: String) -> String {
        normalised
    }
}

struct NoFold(String);
impl LoginIdentified for NoFold {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.0))
    }
}

struct MyJson<T>(T);
impl<T: LoginIdentified> LoginIdentified for MyJson<T> {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        self.0.login_identifier()
    }
}

fn main() {}
