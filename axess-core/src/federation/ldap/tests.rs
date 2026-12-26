use super::*;
use std::time::Duration;

/// A directory that takes the TCP connection and then says nothing. A
/// provider set to STARTTLS cannot upgrade it, so every login would fail;
/// the health check connects as a login does and says so.
#[tokio::test]
async fn the_health_check_connects_with_the_providers_transport_settings() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let silent = tokio::spawn(async move {
        let held = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(held);
    });
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_starttls()
        .with_timeout(Duration::from_millis(300));

    let status = tokio::time::timeout(Duration::from_secs(10), provider.check())
        .await
        .expect("the check ends by itself");
    let HealthStatus::Unhealthy(reason) = &status else {
        panic!("expected the upgrade to go unanswered, got {status:?}");
    };
    assert!(reason.contains("timeout"), "{reason}");
    drop(silent);
}

/// A provider whose every bind is refused as cleartext to a remote host is
/// not healthy, and the check says why without opening a connection.
#[tokio::test]
async fn the_health_check_refuses_what_a_login_would_refuse() {
    let provider = LdapProviderConfig::new("ldap://ad.example.com", "uid={user},dc=example");

    let status = provider.check().await;
    let HealthStatus::Unhealthy(reason) = &status else {
        panic!("expected the cleartext refusal, got {status:?}");
    };
    assert!(reason.contains("cleartext"), "{reason}");
}

/// A directory that answers within the timeout is healthy.
#[tokio::test]
async fn a_directory_that_accepts_the_connection_is_healthy() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let directory = tokio::spawn(async move {
        let held = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(held);
    });
    let provider =
        LdapProviderConfig::new(url, "uid={user},dc=example").with_timeout(Duration::from_secs(5));

    let status = tokio::time::timeout(Duration::from_secs(10), provider.check())
        .await
        .expect("the check ends by itself");
    assert_eq!(status, HealthStatus::Healthy);
    drop(directory);
}
