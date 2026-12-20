//! Benchmarks for the rate limiter: throughput under concurrent load, through
//! a served stack, for an address key, a direct user key's anonymous flood
//! and the per-account login limit.

use axess_core::client_address::TrustedProxies;
use axess_core::principal::{
    AuthWorkloadPrincipal, CliResolver, Presented, Principal, TrustDomain, WorkloadSteps,
};
use axess_core::stack::prelude::*;
use axess_core::stack::{AuthStack, Edge, Sessionless, Stacked, level};
use axess_core::testing::MockResolver;
use axess_core::{LimitedLogin, LoginHandlers, LoginIdentified, RateLimitConfig, RateLimiter};
use axess_identity::TenantId;
use axum::extract::ConnectInfo;
use axum::{Json, Router, body::Body, http::Request, routing::get, routing::post};
use criterion::{Criterion, criterion_group, criterion_main};
use std::borrow::Cow;
use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Duration;
use tower::ServiceExt;

fn config(max_requests: u32) -> RateLimitConfig {
    RateLimitConfig::builder()
        .max_requests(max_requests)
        .window(Duration::from_secs(60))
        .build()
}

/// `routes` served through the stack's edge, for a test client.
fn served(routes: Router<Stacked<Sessionless>>) -> Router {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::loopback_only()));
    stack
        .edge(routes)
        .serve()
        .into_test_router(SocketAddr::from(([127, 0, 0, 1], 1)))
}

fn request_from(ip: [u8; 4]) -> Request<Body> {
    let mut request = Request::builder().uri("/").body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ip, 4000))));
    request
}

fn by_address(max_requests: u32) -> Router {
    served(
        Router::new()
            .route("/", get(|| async { "ok" }))
            .gate(RateLimiter::by_client_address(config(max_requests))),
    )
}

/// Single-threaded throughput: how many requests/sec can the rate limiter handle?
fn bench_ratelimit_throughput(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    // A high limit, so the bench measures the overhead, not the refusal.
    let app = by_address(1_000_000);
    c.bench_function("ratelimit_allow_single_ip", |b| {
        b.to_async(&rt).iter(|| {
            let app = app.clone();
            async move {
                let resp = app
                    .oneshot(black_box(request_from([10, 0, 0, 1])))
                    .await
                    .unwrap();
                black_box(resp.status());
            }
        })
    });
}

/// Multi-address throughput: different keys don't contend.
fn bench_ratelimit_multi_ip(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let app = by_address(1_000_000);
    let mut counter = 0u32;
    c.bench_function("ratelimit_allow_rotating_ips", |b| {
        b.to_async(&rt).iter(|| {
            let app = app.clone();
            counter = counter.wrapping_add(1);
            let ip = [10, 0, ((counter >> 8) & 0xFF) as u8, (counter & 0xFF) as u8];
            async move {
                let resp = app.oneshot(request_from(ip)).await.unwrap();
                black_box(resp.status());
            }
        })
    });
}

/// Cost of a rejected request (429 path).
fn bench_ratelimit_reject(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let app = by_address(1);
    rt.block_on(async {
        app.clone()
            .oneshot(request_from([10, 0, 0, 1]))
            .await
            .unwrap();
    });
    c.bench_function("ratelimit_reject", |b| {
        b.to_async(&rt).iter(|| {
            let app = app.clone();
            async move {
                let resp = app
                    .oneshot(black_box(request_from([10, 0, 0, 1])))
                    .await
                    .unwrap();
                black_box(resp.status());
            }
        })
    });
}

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
}

impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
    fn fold(normalised: String) -> String {
        normalised
    }
}

async fn login(LimitedLogin(Json(form)): LimitedLogin<Json<LoginForm>>) -> String {
    form.username
}

fn login_request() -> Request<Body> {
    let mut request = Request::post("/login")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"username":"alice@example.com"}"#))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 4000))));
    request
}

/// A login through `limit_logins`: one deserialisation and one draw, and the
/// refusal at the account's limit.
fn bench_login_limit(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    for (name, max_requests) in [("login_limit_admit", 1_000_000), ("login_limit_refuse", 1)] {
        let per_account = RateLimiter::by_login_identifier(config(max_requests), 16 * 1024);
        let app = served(Router::new().route("/login", post(login.limit_logins(per_account))));
        rt.block_on(async {
            app.clone().oneshot(login_request()).await.unwrap();
        });
        c.bench_function(name, |b| {
            b.to_async(&rt).iter(|| {
                let app = app.clone();
                async move {
                    let resp = app.oneshot(black_box(login_request())).await.unwrap();
                    black_box(resp.status());
                }
            })
        });
    }
}

/// The workload one request names in `x-workload`.
fn named_workload(presented: &Presented<'_>) -> Option<MockResolver> {
    presented.headers().get("x-workload")?;
    let cli = CliResolver::builder()
        .trust_domain(TrustDomain::new("example.org").expect("a trust domain"))
        .service_name("billing")
        .tenant_id(TenantId::from_bytes([7u8; 16]))
        .tenant_slug("acme")
        .build()
        .expect("a workload");
    Some(MockResolver::new(Principal::Workload(
        cli.workload().clone(),
    )))
}

async fn workload_handler(workload: AuthWorkloadPrincipal) -> String {
    workload.workload_id.to_string()
}

/// A workload route whose handler reads the workload, with a `by_workload`
/// limiter in front of it and without: the handler takes the answer the
/// limiter's read kept, so the difference is the draw, not a second
/// resolution.
fn bench_workload_limit(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    for (name, limited) in [
        ("workload_limit_admit", true),
        ("workload_unlimited", false),
    ] {
        let mut routes: Router<Stacked<level::Workload>> =
            Router::new().route("/", get(workload_handler));
        if limited {
            routes = routes.gate(RateLimiter::by_workload(config(1_000_000)));
        }
        let stack = AuthStack::new((), Edge::new(TrustedProxies::loopback_only()));
        let app = served(stack.workloads(WorkloadSteps::new(named_workload), routes));
        c.bench_function(name, |b| {
            b.to_async(&rt).iter(|| {
                let app = app.clone();
                async move {
                    let mut request = request_from([10, 0, 0, 1]);
                    request.headers_mut().insert(
                        "x-workload",
                        axum::http::HeaderValue::from_static("billing"),
                    );
                    let resp = app.oneshot(black_box(request)).await.unwrap();
                    black_box(resp.status());
                }
            })
        });
    }
}

/// Contended throughput: many tasks hammering one key at once.
fn bench_ratelimit_contended(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let app = by_address(u32::MAX);
    c.bench_function("ratelimit_contended_8_tasks", |b| {
        b.to_async(&rt).iter(|| {
            let app = app.clone();
            async move {
                let tasks: Vec<_> = (0..8u8)
                    .map(|i| {
                        let app = app.clone();
                        tokio::spawn(async move {
                            app.oneshot(request_from([10, 0, 0, i])).await.unwrap();
                        })
                    })
                    .collect();
                for task in tasks {
                    task.await.unwrap();
                }
            }
        })
    });
}

/// Contended throughput across keys: 64 tasks, each its own address, on
/// four worker threads, so the cost is the table's locking, not one bucket's.
fn bench_ratelimit_contended_distinct_keys(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let app = by_address(u32::MAX);
    c.bench_function("ratelimit_contended_64_keys", |b| {
        b.to_async(&rt).iter(|| {
            let app = app.clone();
            async move {
                let tasks: Vec<_> = (0..64u8)
                    .map(|i| {
                        let app = app.clone();
                        tokio::spawn(async move {
                            app.oneshot(request_from([10, 0, 1, i])).await.unwrap();
                        })
                    })
                    .collect();
                for task in tasks {
                    task.await.unwrap();
                }
            }
        })
    });
}

criterion_group!(
    benches,
    bench_ratelimit_throughput,
    bench_ratelimit_multi_ip,
    bench_ratelimit_reject,
    bench_login_limit,
    bench_workload_limit,
    bench_ratelimit_contended,
    bench_ratelimit_contended_distinct_keys
);
criterion_main!(benches);
