//! What is made of each answer the platform's store can give.

use std::cell::{Cell, RefCell};

use axess_testing::mock_tracing::TracingCapture;

use super::*;

/// A store whose readings a test gives, by their number from zero.
struct Given<F> {
    reading: F,
    read: Cell<usize>,
    paused: RefCell<Vec<Duration>>,
}

fn given<F: Fn(usize) -> Reading>(reading: F) -> Given<F> {
    Given {
        reading,
        read: Cell::new(0),
        paused: RefCell::default(),
    }
}

impl<F: Fn(usize) -> Reading> Store for Given<F> {
    fn read(&self) -> Reading {
        let at = self.read.get();
        self.read.set(at + 1);
        (self.reading)(at)
    }

    fn pause(&self, pause: Duration) {
        self.paused.borrow_mut().push(pause);
    }
}

fn root(name: &str) -> CertificateDer<'static> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("no names");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.self_signed(&key).expect("a root").der().clone()
}

fn reading(certificates: &[&CertificateDer<'static>], errors: Vec<ReadError>) -> Reading {
    Reading {
        certificates: certificates.iter().copied().cloned().collect(),
        errors,
    }
}

fn user_settings_failed() -> ReadError {
    ReadError::Store("failed to load user trust settings: I/O error.".to_owned())
}

fn holds_exactly(roots: &RootCertStore, expected: &[&CertificateDer<'static>]) {
    let mut only = RootCertStore::empty();
    for certificate in expected {
        only.add((*certificate).clone()).expect("a root");
    }
    assert_eq!(roots.roots, only.roots);
}

/// The system's list holds a root the user marked as never to be trusted.
/// Without the user's settings the reading holds that root, so a client must
/// not be built on it: the next reading, with the settings, leaves it out.
#[test]
fn a_root_the_user_distrusts_is_not_trusted_when_the_users_settings_fail() {
    let (trusted, distrusted) = (root("trusted"), root("distrusted by the user"));
    let store = given(|at| match at {
        0 => reading(&[&trusted, &distrusted], vec![user_settings_failed()]),
        _ => reading(&[&trusted], vec![]),
    });
    let roots = roots(&store, vec![]).expect("the second reading is whole");
    holds_exactly(&roots, &[&trusted]);
}

/// A store whose settings are never read is refused with what failed, after
/// four readings, whatever certificates the readings hold and whatever root
/// the caller adds.
#[test]
fn a_store_whose_settings_are_never_read_is_refused() {
    let (system, own) = (root("system"), root("own"));
    for what in [
        "failed to load user trust settings: I/O error.",
        "failed to load admin trust settings: I/O error.",
        "failed to load system trust settings: I/O error.",
        "certificate not trusted: I/O error.",
    ] {
        let store = given(|_| reading(&[&system], vec![ReadError::Store(what.to_owned())]));
        let refused = roots(&store, vec![own.clone()])
            .expect_err("the settings are unknown")
            .to_string();
        assert!(refused.contains("could not be read"), "{refused}");
        assert!(refused.contains(what), "{refused}");
        assert_eq!(store.read.get(), 4);
        assert_eq!(*store.paused.borrow(), PAUSES);
    }
}

#[test]
fn a_store_that_fails_is_read_again_until_it_answers() {
    let system = root("system");
    for failures in 0..=PAUSES.len() {
        let store = given(|at| {
            if at < failures {
                reading(&[], vec![user_settings_failed()])
            } else {
                reading(&[&system], vec![])
            }
        });
        let roots = roots(&store, vec![]).expect("the last reading is whole");
        holds_exactly(&roots, &[&system]);
        assert_eq!(store.read.get(), failures + 1);
        assert_eq!(*store.paused.borrow(), PAUSES[..failures]);
    }
}

/// A file only adds roots, so the others are trusted without it: the store
/// is read once, and the warning names the file.
#[test]
fn a_file_that_cannot_be_read_is_a_warning_beside_one_that_can() {
    let found = root("found");
    let store = given(|_| {
        reading(
            &[&found],
            vec![ReadError::File(
                "failed to open file at '/roots/b.pem'".to_owned(),
            )],
        )
    });
    let capture = TracingCapture::install();
    let roots = roots(&store, vec![]).expect("one file was read");
    holds_exactly(&roots, &[&found]);
    assert_eq!(store.read.get(), 1);
    assert!(
        capture.contains_at_level(tracing::Level::WARN, "/roots/b.pem"),
        "{:?}",
        capture.events()
    );
}

/// A refusal tells a store nothing could be read from from one that was read
/// and is empty.
#[test]
fn a_store_without_a_certificate_says_whether_it_was_read() {
    let empty = given(|_| Reading::default());
    let refused = roots(&empty, vec![]).expect_err("no root").to_string();
    assert!(refused.contains("holds no certificate"), "{refused}");

    let files = |count: usize| {
        (0..count)
            .map(|n| ReadError::File(format!("failed to open file {n}")))
            .collect()
    };
    let unread = given(|_| reading(&[], files(5)));
    let refused = roots(&unread, vec![]).expect_err("no root").to_string();
    assert!(
        refused.contains("no certificate could be read"),
        "{refused}"
    );
    assert!(refused.contains("file 0; failed"), "{refused}");
    assert!(refused.ends_with("file 2; and 2 more"), "{refused}");
    assert!(!refused.contains("holds no certificate"), "{refused}");
}

/// A root of the caller's own is enough where the platform holds none.
#[test]
fn a_root_of_the_callers_stands_beside_an_empty_store() {
    let own = root("own");
    let roots = roots(&given(|_| Reading::default()), vec![own.clone()]).expect("one root");
    holds_exactly(&roots, &[&own]);
}

/// The reader's errors are sorted by what they leave unknown: an error of
/// the operating system's store, or a kind this crate does not know, is the
/// store's; a path that cannot be opened is a file's.
#[test]
fn an_error_of_the_operating_system_leaves_the_store_unknown() {
    let missing = std::path::Path::new("/axess/no/such/file.pem");
    let mut read = rustls_native_certs::load_certs_from_paths(Some(missing), None);
    read.errors.push(rustls_native_certs::Error {
        context: "failed to load user trust settings",
        kind: rustls_native_certs::ErrorKind::Os("I/O error.".into()),
    });
    let reading = Reading::from(read);
    let unknown = reading.unknown().expect("the settings failed");
    assert!(unknown.contains("user trust settings"), "{unknown}");
    assert!(!unknown.contains("no/such"), "{unknown}");
    let unread = reading.unread_files().expect("the file is missing");
    assert!(unread.contains("no/such/file.pem"), "{unread}");
}

/// The store of the machine the tests run on is read whole. A Mac whose user
/// or administrator has made no settings answers so for that domain, and
/// that is no error.
#[cfg(target_os = "macos")]
#[test]
fn the_store_of_this_mac_is_read() {
    let reading = read(&Host).expect("the store is read");
    assert!(!reading.certificates.is_empty());
    assert!(reading.errors.is_empty(), "{:?}", reading.errors);
}
