//! The cache on a Valkey user restricted by command and by key, and what the
//! log and the health check say when that user may not run scripts, and when no
//! server answers: an operator tells the two apart by them, and in both the
//! provider answers every check.

use super::live_tests::live_client;
use super::*;
use crate::authz::cache::test_support::{CountingProvider, guest_session, uid};
use crate::testing::valkey_server::AclUser;
use axess_testing::mock_tracing::TracingCapture;
use fred::types::config::{ConnectionConfig, PerformanceConfig};
use std::sync::atomic::{AtomicUsize, Ordering};

fn cache_on(client: Client, prefix: &str) -> ValkeyEntityCache<CountingProvider> {
    let provider = CountingProvider {
        calls: Arc::new(AtomicUsize::new(0)),
    };
    ValkeyEntityCache::with_options(provider, client, prefix, Duration::from_secs(60))
}

/// Make the same check twice, and count the builds of the provider.
async fn check_twice(cache: &ValkeyEntityCache<CountingProvider>) -> usize {
    let user = uid("App::User::\"alice\"");
    let (doc, view) = (uid("App::Doc::\"d1\""), uid("App::Action::\"View\""));
    for _ in 0..2 {
        cache
            .entities_for(&guest_session(), &user, &doc, &view)
            .await
            .expect("the provider answers");
    }
    cache.inner().calls.load(Ordering::SeqCst)
}

/// How many log lines hold `text`.
fn lines(capture: &TracingCapture, text: &str) -> usize {
    let events = capture.events();
    events.iter().filter(|e| e.message.contains(text)).count()
}

/// Where scripts are refused, nothing is stored, each load says so with the
/// server's `NOPERM`, no read fails, and the health check passes.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_a_user_that_may_not_run_scripts_caches_nothing_and_the_log_says_so() {
    let capture = TracingCapture::install();
    let admin = live_client().await;
    let sweep = crate::testing::valkey_sweep::on_node("noscript");
    let prefix = sweep.prefix().to_owned();
    let name = prefix.replace(|c: char| !c.is_ascii_alphanumeric(), "");
    let rules = ["on", ">pw", "~*", "&*", "+@all", "-@scripting"];
    let user = AclUser::make(&admin, &name, &rules).await;
    let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let url = url.replacen("redis://", &format!("redis://{name}:pw@"), 1);
    let restricted = Client::new(Config::from_url(&url).expect("url"), None, None, None);
    restricted.init().await.expect("connect as that user");
    let cache = sweep.hold(cache_on(restricted, &prefix));

    assert_eq!(check_twice(&cache).await, 2, "nothing is cached");

    assert_eq!(lines(&capture, "storing the entry failed"), 2);
    assert_eq!(lines(&capture, "NOPERM"), 2);
    assert_eq!(lines(&capture, "GET failed"), 0);
    assert_eq!(cache.check().await, HealthStatus::Healthy);
    user.remove(&admin).await;
}

/// The rights the chapter on the backends (`docs/sessions/backends.md`) lists
/// are enough to store an entry, also where the names of expired ones leave
/// the index, to serve it, and to drop it: change the list there with this.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_rights_of_the_chapter_are_enough_for_the_entity_cache() {
    let capture = TracingCapture::install();
    let admin = live_client().await;
    let sweep = crate::testing::valkey_sweep::on_node("cache_rights");
    let prefix = sweep.prefix().to_owned();
    let commands = "+eval +time +get +set +del +scan +sadd +srem +srandmember +zadd +zrem \
                    +zrangebyscore +pttl +pexpire +ping";
    let mut rules: Vec<String> = commands.split_whitespace().map(str::to_owned).collect();
    rules.push(format!("~{{{prefix}}}:authz-entities*"));
    let (allowed, client) = AclUser::signed_in(&admin, &rules).await;
    let provider = CountingProvider {
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let brief = Duration::from_millis(20);
    let brief = ValkeyEntityCache::with_options(provider, client.clone(), &*prefix, brief);
    let cache = sweep.hold(cache_on(client, &prefix));
    let (alice, view) = (uid("App::User::\"alice\""), uid("App::Action::\"View\""));
    let [doc, other] = ["App::Doc::\"d1\"", "App::Doc::\"d2\""].map(uid);

    assert_eq!(check_twice(&cache).await, 1, "the entry is cached");
    // Named in the index of `alice` too, which outlives it.
    brief
        .entities_for(&guest_session(), &alice, &other, &view)
        .await
        .expect("the provider answers");
    tokio::time::sleep(Duration::from_millis(100)).await;
    cache.invalidate_resource(&doc).await.expect("dropped");
    assert_eq!(check_twice(&cache).await, 2, "built and cached again");
    cache.invalidate_all().await.expect("dropped");
    assert_eq!(check_twice(&cache).await, 3, "built and cached again");

    assert_eq!(lines(&capture, "valkey cache:"), 0);
    assert_eq!(cache.check().await, HealthStatus::Healthy);
    allowed.remove(&admin).await;
}

/// Where no server answers, the reads fail as well, no line names `NOPERM`,
/// and the health check fails.
#[tokio::test]
async fn a_server_that_does_not_answer_fails_the_reads_and_the_health_check() {
    let capture = TracingCapture::install();
    // Nothing listens on port 1. The client gives up a command after a time,
    // where one without a timeout waits for the server.
    let mut config = Config::from_url("redis://127.0.0.1:1/").expect("url");
    config.fail_fast = true;
    let connection = ConnectionConfig {
        max_command_attempts: 1,
        internal_command_timeout: Duration::from_millis(50),
        ..Default::default()
    };
    let timeouts = PerformanceConfig {
        default_command_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let client = Client::new(config, Some(timeouts), Some(connection), None);
    let cache = cache_on(client, "absent");

    assert_eq!(check_twice(&cache).await, 2);

    assert_eq!(lines(&capture, "GET failed"), 2);
    assert_eq!(lines(&capture, "NOPERM"), 0);
    assert!(matches!(cache.check().await, HealthStatus::Unhealthy(_)));
}
