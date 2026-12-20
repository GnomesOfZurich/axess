#![cfg(feature = "outbound-mtls")]
//! `install_default_provider` in a process that runs on another provider
//! already: it reports that the default provider is not in force, rather
//! than leaving the HTTP and LDAP clients on the other one unseen.
//! Its own test binary, so that no other test installs a provider first.

use rustls::crypto::aws_lc_rs;

#[test]
fn the_default_installer_reports_a_process_that_runs_on_another_provider() {
    // rustls installs its own aws-lc-rs provider, without the default
    // provider's hybrid groups in its order, as it does the first time any
    // crate builds a configuration without one.
    assert!(aws_lc_rs::default_provider().install_default().is_ok());

    assert_eq!(
        axess_core::tls::install_default_provider(),
        Err(axess_core::tls::OtherProviderInstalled)
    );
    assert_eq!(
        axess_core::tls::install_default_provider(),
        Err(axess_core::tls::OtherProviderInstalled),
        "a second call finds the same provider"
    );
}
