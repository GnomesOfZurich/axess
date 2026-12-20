#![cfg(feature = "outbound-mtls")]
//! The key exchange groups and cipher suites of the providers in
//! `axess_core::tls`, and what they agree with a peer: handshakes between a
//! rustls client and server in memory, with no network and no provider
//! installed for the process.

use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair, SignatureAlgorithm};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, alg_id};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, SignatureScheme,
};

/// The names of `provider`'s key exchange groups, in its order of
/// preference.
fn group_names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

/// rustls's aws-lc-rs provider with only `groups` for key exchange: a peer
/// that offers those groups and no others.
fn peer_with(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    })
}

/// A client on `client` and a server on `server`, the server presenting a
/// self-signed ECDSA P-256 certificate for `localhost` that the client
/// trusts.
fn configs(
    client: Arc<CryptoProvider>,
    server: Arc<CryptoProvider>,
) -> (ClientConfig, ServerConfig) {
    configs_signed(client, server, &rcgen::PKCS_ECDSA_P256_SHA256)
}

/// As [`configs`], the server's key and its certificate's signature being
/// of `algorithm`.
fn configs_signed(
    client: Arc<CryptoProvider>,
    server: Arc<CryptoProvider>,
    algorithm: &'static SignatureAlgorithm,
) -> (ClientConfig, ServerConfig) {
    let key = KeyPair::generate_for(algorithm).expect("a key");
    let certificate = CertificateParams::new(vec!["localhost".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key)
        .expect("a certificate");
    let der: CertificateDer<'static> = certificate.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).expect("the certificate as a root");
    let client = ClientConfig::builder_with_provider(client)
        .with_safe_default_protocol_versions()
        .expect("the client's protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(server)
        .with_safe_default_protocol_versions()
        .expect("the server's protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("the server's certificate");
    (client, server)
}

/// Run a handshake between the two configurations, in memory, and give
/// both ends once it is complete. An error says which end refused.
fn handshake(
    client: ClientConfig,
    server: ServerConfig,
) -> Result<(ClientConnection, ServerConnection), String> {
    let name = ServerName::try_from("localhost").map_err(|error| error.to_string())?;
    let mut client =
        ClientConnection::new(Arc::new(client), name).map_err(|error| error.to_string())?;
    let mut server = ServerConnection::new(Arc::new(server)).map_err(|error| error.to_string())?;
    let mut wire = Vec::new();
    for _ in 0..16 {
        wire.clear();
        while client.wants_write() {
            client
                .write_tls(&mut wire)
                .map_err(|error| error.to_string())?;
        }
        let mut unread = wire.as_slice();
        while !unread.is_empty() {
            server
                .read_tls(&mut unread)
                .map_err(|error| error.to_string())?;
            server
                .process_new_packets()
                .map_err(|error| format!("server: {error}"))?;
        }
        wire.clear();
        while server.wants_write() {
            server
                .write_tls(&mut wire)
                .map_err(|error| error.to_string())?;
        }
        let mut unread = wire.as_slice();
        while !unread.is_empty() {
            client
                .read_tls(&mut unread)
                .map_err(|error| error.to_string())?;
            client
                .process_new_packets()
                .map_err(|error| format!("client: {error}"))?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok((client, server));
        }
    }
    Err("the handshake did not complete".to_owned())
}

#[test]
fn the_default_provider_offers_x25519mlkem768_then_secp256r1mlkem768_then_secp384r1() {
    assert_eq!(
        group_names(&axess_core::tls::default_provider()),
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::secp384r1,
        ]
    );
}

#[test]
fn a_handshake_with_the_default_provider_negotiates_x25519mlkem768() {
    // The server is rustls's own aws-lc-rs provider, which has X25519 and
    // P-256 on their own among its groups: what is agreed is what the
    // client offers.
    let (client, server) = configs(
        axess_core::tls::default_provider(),
        Arc::new(aws_lc_rs::default_provider()),
    );

    let (client, server) = handshake(client, server).expect("a completed handshake");

    for agreed in [
        client.negotiated_key_exchange_group(),
        server.negotiated_key_exchange_group(),
    ] {
        assert_eq!(
            agreed.map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
    }
}

#[test]
fn a_peer_that_offers_only_classical_x25519_or_p256_fails_the_handshake_on_the_default_provider() {
    for classical in [aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1] {
        let (client, server) = configs(
            peer_with(vec![classical]),
            axess_core::tls::default_provider(),
        );
        let refused = handshake(client, server).expect_err("a classical-only client");
        assert!(refused.starts_with("server: "), "{classical:?}: {refused}");

        let (client, server) = configs(
            axess_core::tls::default_provider(),
            peer_with(vec![classical]),
        );
        let refused = handshake(client, server).expect_err("a classical-only server");
        assert!(refused.starts_with("server: "), "{classical:?}: {refused}");
    }
}

/// rustls's aws-lc-rs provider with every group and cipher suite it has: a
/// peer that agrees whatever the other end asks for.
fn peer_with_everything() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: aws_lc_rs::ALL_CIPHER_SUITES.to_vec(),
        kx_groups: aws_lc_rs::ALL_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    })
}

#[test]
fn the_strict_provider_offers_mlkem1024_then_the_p384_hybrid_then_secp384r1_and_one_cipher_suite() {
    let strict = axess_core::tls::cnsa_transition_provider();

    assert_eq!(
        group_names(&strict),
        [
            NamedGroup::MLKEM1024,
            NamedGroup::secp384r1MLKEM1024,
            NamedGroup::secp384r1
        ]
    );
    let suites: Vec<CipherSuite> = strict
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .collect();
    assert_eq!(suites, [CipherSuite::TLS13_AES_256_GCM_SHA384]);
}

/// Reads the fields of a TLS message from the front of its bytes.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, length: usize) -> &'a [u8] {
        let (field, rest) = self.0.split_at(length);
        self.0 = rest;
        field
    }

    fn number(&mut self, width: usize) -> usize {
        self.take(width)
            .iter()
            .fold(0, |number, &byte| (number << 8) | usize::from(byte))
    }

    /// A field that its length precedes, the length being `width` bytes.
    fn sized(&mut self, width: usize) -> &'a [u8] {
        let length = self.number(width);
        self.take(length)
    }
}

/// The key shares in the hello of a client on `config`, read from the
/// bytes it writes: each share's group and the length of its key, in the
/// hello's order.
fn key_shares(config: ClientConfig) -> Vec<(NamedGroup, usize)> {
    const HANDSHAKE: usize = 22;
    const CLIENT_HELLO: usize = 1;
    const KEY_SHARE: usize = 51;
    let name = ServerName::try_from("localhost").expect("a server name");
    let mut client = ClientConnection::new(Arc::new(config), name).expect("a client");
    let mut wire = Vec::new();
    client.write_tls(&mut wire).expect("the client's hello");
    let mut record = Fields(&wire);
    assert_eq!(record.number(1), HANDSHAKE);
    record.take(2); // the record's protocol version
    let mut hello = Fields(record.sized(2));
    assert!(record.0.is_empty(), "the hello is one record");
    assert_eq!(hello.number(1), CLIENT_HELLO);
    let mut hello = Fields(hello.sized(3));
    hello.take(2 + 32); // the legacy version and the random
    hello.sized(1); // the legacy session id
    hello.sized(2); // the cipher suites
    hello.sized(1); // the compression methods
    let mut extensions = Fields(hello.sized(2));
    while !extensions.0.is_empty() {
        let kind = extensions.number(2);
        let mut extension = Fields(extensions.sized(2));
        if kind == KEY_SHARE {
            let mut entries = Fields(extension.sized(2));
            let mut shares = Vec::new();
            while !entries.0.is_empty() {
                let code = u16::try_from(entries.number(2)).expect("a two-byte group");
                let group = NamedGroup::from(code);
                shares.push((group, entries.sized(2).len()));
            }
            return shares;
        }
    }
    panic!("a hello without the key share extension")
}

#[test]
fn a_client_on_the_default_provider_sends_x25519mlkem768_and_secp384r1_key_shares() {
    let (client, _) = configs(
        axess_core::tls::default_provider(),
        Arc::new(aws_lc_rs::default_provider()),
    );

    // X25519MLKEM768's key is an ML-KEM-768 key (1184 bytes) and an X25519
    // key (32); a P-384 key is an uncompressed point (97).
    assert_eq!(
        key_shares(client),
        [
            (NamedGroup::X25519MLKEM768, 1216),
            (NamedGroup::secp384r1, 97)
        ]
    );
}

#[test]
fn a_client_on_the_strict_provider_sends_its_mlkem1024_key_share_first() {
    let (client, _) = configs_signed(
        axess_core::tls::cnsa_transition_provider(),
        axess_core::tls::cnsa_transition_provider(),
        &rcgen::PKCS_ECDSA_P384_SHA384,
    );

    let shares = key_shares(client);

    // An ML-KEM-1024 key is 1568 bytes. The second share is for one of the
    // provider's other two groups; which one is rustls's choice.
    assert_eq!(shares.first(), Some(&(NamedGroup::MLKEM1024, 1568)));
    assert_eq!(shares.len(), 2, "{shares:?}");
    assert!(
        [NamedGroup::secp384r1MLKEM1024, NamedGroup::secp384r1].contains(&shares[1].0),
        "{shares:?}"
    );
}

#[test]
fn a_client_on_the_strict_provider_sends_only_the_agreed_groups_key_share_on_its_next_hello() {
    let (client, server) = configs_signed(
        axess_core::tls::cnsa_transition_provider(),
        peer_with(vec![
            aws_lc_rs::kx_group::SECP384R1MLKEM1024,
            aws_lc_rs::kx_group::SECP384R1,
        ]),
        &rcgen::PKCS_ECDSA_P384_SHA384,
    );
    // A clone shares the client's session store, where rustls remembers
    // the group the server agreed.
    handshake(client.clone(), server).expect("a completed handshake");

    // The hybrid's key is a P-384 point (97 bytes) and an ML-KEM-1024 key
    // (1568).
    assert_eq!(key_shares(client), [(NamedGroup::secp384r1MLKEM1024, 1665)]);
}

/// The group both ends of a completed handshake agreed, the client's
/// first.
fn agreed_groups(client: &ClientConnection, server: &ServerConnection) -> [Option<NamedGroup>; 2] {
    [
        client
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        server
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
    ]
}

/// The group a client on the strict provider agrees with a server on
/// `server`, as both ends see it.
fn agreed_by_a_strict_client(server: Arc<CryptoProvider>) -> [Option<NamedGroup>; 2] {
    let (client, server) = configs_signed(
        axess_core::tls::cnsa_transition_provider(),
        server,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    );
    let (client, server) = handshake(client, server).expect("a completed handshake");
    agreed_groups(&client, &server)
}

#[test]
fn a_client_and_a_server_on_the_strict_provider_agree_mlkem1024() {
    // rustls names the hybrid by the code point the IETF draft assigns it.
    assert_eq!(u16::from(NamedGroup::secp384r1MLKEM1024), 0x11ed);
    let (client, server) = configs_signed(
        axess_core::tls::cnsa_transition_provider(),
        axess_core::tls::cnsa_transition_provider(),
        &rcgen::PKCS_ECDSA_P384_SHA384,
    );

    let (client, server) = handshake(client, server).expect("a completed handshake");

    assert_eq!(
        agreed_groups(&client, &server),
        [Some(NamedGroup::MLKEM1024); 2]
    );
    assert_eq!(
        client.negotiated_cipher_suite().map(|suite| suite.suite()),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
}

#[test]
fn the_strict_provider_agrees_mlkem1024_with_a_server_that_has_every_group() {
    assert_eq!(
        agreed_by_a_strict_client(peer_with_everything()),
        [Some(NamedGroup::MLKEM1024); 2]
    );
}

#[test]
fn the_strict_provider_agrees_the_hybrid_with_a_server_without_mlkem1024_on_its_own() {
    let server = peer_with(vec![
        aws_lc_rs::kx_group::SECP384R1MLKEM1024,
        aws_lc_rs::kx_group::SECP384R1,
    ]);

    assert_eq!(
        agreed_by_a_strict_client(server),
        [Some(NamedGroup::secp384r1MLKEM1024); 2]
    );
}

#[test]
fn the_strict_provider_agrees_secp384r1_with_a_server_that_has_only_p384() {
    let server = peer_with(vec![aws_lc_rs::kx_group::SECP384R1]);

    assert_eq!(
        agreed_by_a_strict_client(server),
        [Some(NamedGroup::secp384r1); 2]
    );
}

/// The group a server on the strict provider agrees with a client on
/// `client`, as both ends see it.
fn agreed_by_a_strict_server(client: Arc<CryptoProvider>) -> [Option<NamedGroup>; 2] {
    let (client, server) = configs_signed(
        client,
        axess_core::tls::cnsa_transition_provider(),
        &rcgen::PKCS_ECDSA_P384_SHA384,
    );
    let (client, server) = handshake(client, server).expect("a completed handshake");
    agreed_groups(&client, &server)
}

#[test]
fn a_server_on_the_strict_provider_agrees_the_hybrid_with_a_client_that_prefers_p384() {
    let client = peer_with(vec![
        aws_lc_rs::kx_group::SECP384R1,
        aws_lc_rs::kx_group::SECP384R1MLKEM1024,
    ]);

    assert_eq!(
        agreed_by_a_strict_server(client),
        [Some(NamedGroup::secp384r1MLKEM1024); 2]
    );
}

#[test]
fn a_server_on_the_strict_provider_agrees_secp384r1_with_a_client_on_the_default_provider() {
    // The default provider's hybrids hold ML-KEM-768, which the strict
    // provider lacks.
    assert_eq!(
        agreed_by_a_strict_server(axess_core::tls::default_provider()),
        [Some(NamedGroup::secp384r1); 2]
    );
}

#[test]
fn the_strict_provider_refuses_a_peer_with_only_x25519() {
    for (client, server) in [
        configs_signed(
            axess_core::tls::cnsa_transition_provider(),
            peer_with(vec![aws_lc_rs::kx_group::X25519]),
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ),
        configs_signed(
            peer_with(vec![aws_lc_rs::kx_group::X25519]),
            axess_core::tls::cnsa_transition_provider(),
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ),
    ] {
        let refused = handshake(client, server).expect_err("a peer with only X25519");
        assert!(refused.starts_with("server: "), "{refused}");
    }
}

#[test]
fn the_strict_provider_refuses_a_peer_without_aes_256_gcm() {
    let without_aes_256 = Arc::new(CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..aws_lc_rs::default_provider()
    });
    let (client, server) = configs_signed(
        axess_core::tls::cnsa_transition_provider(),
        without_aes_256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    );

    let refused = handshake(client, server).expect_err("a server without AES-256-GCM");
    assert!(refused.starts_with("server: "), "{refused}");
}

#[test]
fn the_strict_provider_verifies_only_ecdsa_p384_with_sha384_and_ml_dsa_87() {
    let signatures = axess_core::tls::cnsa_transition_provider().signature_verification_algorithms;

    assert_eq!(
        signatures.supported_schemes(),
        [
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ML_DSA_87
        ]
    );
    let chain: Vec<_> = signatures
        .all
        .iter()
        .map(|algorithm| (algorithm.public_key_alg_id(), algorithm.signature_alg_id()))
        .collect();
    assert_eq!(
        chain,
        [
            (alg_id::ECDSA_P384, alg_id::ECDSA_SHA384),
            (alg_id::ML_DSA_87, alg_id::ML_DSA_87),
        ]
    );
}

#[test]
fn the_strict_provider_refuses_a_server_certificate_on_p256_or_ed25519() {
    for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ED25519] {
        let (client, server) = configs_signed(
            axess_core::tls::cnsa_transition_provider(),
            peer_with_everything(),
            algorithm,
        );

        let refused = handshake(client, server).expect_err("a server certificate below the floor");
        assert!(
            refused.starts_with("server: ") || refused.starts_with("client: "),
            "{refused}"
        );
    }
}
