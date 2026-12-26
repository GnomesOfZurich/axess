//! A client of an application under test: it keeps the cookies it is set
//! and sends one request [`RUNS`] times for the counting.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use tokio::runtime::Runtime;
use tower::ServiceExt;

use crate::count::{Cost, RUNS, cost_of};

const AGENT: &str = "Mozilla/5.0 (a browser)";
pub const HOST: &str = "app.example.org";
pub const ORIGIN: &str = "https://app.example.org";

/// The runs before the counting: what a first request sets up for good (a
/// thread's lazily made state, a pool's connection) is no request's cost.
const WARMING: usize = 3;

/// How many requests [`Client::cost`] sends in all.
pub const SENT: usize = WARMING + RUNS as usize;

#[derive(Clone, Default)]
pub struct Client {
    pub cookies: BTreeMap<String, String>,
}

impl Client {
    pub fn request(&self, method: &str, path: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST)
            .header(header::USER_AGENT, AGENT);
        if !self.cookies.is_empty() {
            let cookies: Vec<String> = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::empty()).expect("a request")
    }

    /// Send one request and keep the cookies its answer sets.
    pub fn send(
        &mut self,
        runtime: &Runtime,
        app: &Router,
        request: Request<Body>,
    ) -> Response<Body> {
        let Ok(response) = runtime.block_on(app.clone().oneshot(request));
        assert!(response.status().is_success(), "{}", response.status());
        for value in response.headers().get_all(header::SET_COOKIE) {
            let text = value.to_str().expect("a cookie is text");
            let pair = text.split(';').next().unwrap_or(text);
            let (name, value) = pair.split_once('=').expect("a cookie has a name");
            self.cookies.insert(name.to_owned(), value.to_owned());
        }
        response
    }

    /// The cost of one such request, each answered `200`.
    pub fn cost(
        &self,
        runtime: &Runtime,
        app: &Router,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Cost {
        let once = || {
            let request = self.request(method, path, headers);
            let app = app.clone();
            async move {
                let Ok(response) = app.oneshot(request).await;
                assert_eq!(response.status(), StatusCode::OK);
            }
        };
        runtime.block_on(async {
            for run in std::iter::repeat_with(once).take(WARMING) {
                run.await;
            }
        });
        cost_of(
            runtime,
            std::iter::repeat_with(once).take(RUNS as usize).collect(),
        )
    }
}

pub fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

pub fn text(runtime: &Runtime, response: Response<Body>) -> String {
    let bytes = runtime
        .block_on(axum::body::to_bytes(response.into_body(), 4096))
        .expect("a short body");
    String::from_utf8(bytes.to_vec()).expect("a text body")
}
