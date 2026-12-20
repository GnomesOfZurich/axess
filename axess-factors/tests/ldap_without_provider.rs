#![cfg(feature = "ldap")]
//! A directory connection over TLS (`ldaps://`, or STARTTLS) runs on the
//! rustls provider the process installed. With none installed it is
//! refused before a byte is sent, naming the missing provider, rather than
//! made on the provider rustls's crate features name, and the refusal
//! installs none. Its own test binary, so that no other test installs a
//! provider first.

use std::time::Duration;

use axess_factors::ldap::{LdapError, LdapProvider, LdapProviderConfig};
use tokio_rustls::rustls::crypto::CryptoProvider;

/// A directory that accepts every connection and never answers.
async fn silent_directory() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let port = listener.local_addr().expect("its address").port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    port
}

#[tokio::test]
async fn a_tls_directory_connection_with_no_installed_provider_is_refused() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider is installed before the connections are made"
    );
    let port = silent_directory().await;
    for config in [
        LdapProviderConfig::new(format!("ldaps://127.0.0.1:{port}"), "uid={user},dc=example"),
        LdapProviderConfig::new(format!("ldap://127.0.0.1:{port}"), "uid={user},dc=example")
            .with_starttls(),
        // The directory client reads the URL as a URL parser does: spaces
        // and control characters around it are trimmed, and a tab or a
        // line break inside it is dropped. These are TLS connections too.
        LdapProviderConfig::new(
            format!(" ldaps://127.0.0.1:{port}"),
            "uid={user},dc=example",
        ),
        LdapProviderConfig::new(format!(" ldap://127.0.0.1:{port}"), "uid={user},dc=example")
            .with_starttls(),
        LdapProviderConfig::new(
            format!("ld\tap://127.0.0.1:{port}"),
            "uid={user},dc=example",
        )
        .with_starttls(),
        LdapProviderConfig::new(
            format!("\nLDAPS://127.0.0.1:{port}\t"),
            "uid={user},dc=example",
        ),
    ] {
        let url = config.url.clone();
        let result = config
            .with_timeout(Duration::from_secs(2))
            .verify_bind("alice", "uid=alice,dc=example", "a password")
            .await;
        assert!(
            matches!(&result, Err(LdapError::Config(text)) if text.contains("crypto provider")),
            "{url}: {result:?}"
        );
    }
    assert!(
        CryptoProvider::get_default().is_none(),
        "a refused connection installed a provider"
    );
}
