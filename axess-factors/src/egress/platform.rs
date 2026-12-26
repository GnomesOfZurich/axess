//! The operating system's trust store, read as the roots of
//! [`TrustAnchors::platform`](super::TrustAnchors::platform).
//!
//! On macOS a root is trusted by the settings of three domains: the user's
//! stand over the administrator's, and those over the system's. A domain
//! that cannot be read may hold the setting that a root the system trusts is
//! not to be, so a reading that failed in part is not a smaller store but an
//! unknown one, and no client is built on it. A file or a directory of
//! certificates only adds roots: without one of them a client trusts fewer
//! servers and none more.

use std::time::Duration;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;

/// The pauses before the second, the third and the fourth reading of a store
/// that could not be read. macOS answers an I/O error now and then while
/// many threads or processes read the settings, and the next reading
/// succeeds.
const PAUSES: [Duration; 3] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
];

/// The most errors one message quotes: a directory may hold hundreds of
/// files.
const QUOTED: usize = 3;

/// Where the platform's certificates are read from, and how a pause between
/// two readings passes.
pub(super) trait Store {
    fn read(&self) -> Reading;
    fn pause(&self, pause: Duration);
}

/// What one reading of the store found, and what it could not read.
#[derive(Debug, Default)]
pub(super) struct Reading {
    pub(super) certificates: Vec<CertificateDer<'static>>,
    pub(super) errors: Vec<ReadError>,
}

/// Something of the store that could not be read, in the words of the error.
#[derive(Debug)]
pub(super) enum ReadError {
    /// The store itself or its trust settings, of a domain or of one
    /// certificate: which roots are trusted is not known.
    Store(String),
    /// A file or a directory of certificates.
    File(String),
}

impl Reading {
    /// Why the reading does not say which roots are trusted, if it does not.
    fn unknown(&self) -> Option<String> {
        quoted(self.errors.iter().filter_map(|error| match error {
            ReadError::Store(what) => Some(what.as_str()),
            ReadError::File(_) => None,
        }))
    }

    /// The files and directories that could not be read, if any.
    fn unread_files(&self) -> Option<String> {
        quoted(self.errors.iter().filter_map(|error| match error {
            ReadError::File(what) => Some(what.as_str()),
            ReadError::Store(_) => None,
        }))
    }
}

/// The first of `errors` and how many follow, or `None` when there is none.
fn quoted<'a>(mut errors: impl Iterator<Item = &'a str>) -> Option<String> {
    let first: Vec<&str> = errors.by_ref().take(QUOTED).collect();
    let more = errors.count();
    match (first.is_empty(), more) {
        (true, _) => None,
        (false, 0) => Some(first.join("; ")),
        (false, more) => Some(format!("{}; and {more} more", first.join("; "))),
    }
}

/// The operating system's store, or the files `SSL_CERT_FILE` and
/// `SSL_CERT_DIR` name in its place.
pub(super) struct Host;

impl Store for Host {
    fn read(&self) -> Reading {
        rustls_native_certs::load_native_certs().into()
    }

    /// The client is built in a call that is not async, so the thread waits.
    fn pause(&self, pause: Duration) {
        std::thread::sleep(pause);
    }
}

impl From<rustls_native_certs::CertificateResult> for Reading {
    /// A macOS domain without settings is no error: security-framework
    /// answers `errSecNoTrustSettings` as a domain that holds no
    /// certificate.
    fn from(read: rustls_native_certs::CertificateResult) -> Self {
        use rustls_native_certs::ErrorKind;
        let errors = read.errors.into_iter().map(|error| {
            let what = error.to_string();
            match error.kind {
                ErrorKind::Io { .. } | ErrorKind::Pem(_) => ReadError::File(what),
                _ => ReadError::Store(what),
            }
        });
        Self {
            certificates: read.certs,
            errors: errors.collect(),
        }
    }
}

/// The roots of `store` and `extra` beside them.
///
/// A store that could not be read is read again after a pause, four times in
/// all, and then refused with what failed. A certificate file that could not
/// be read is a warning while another certificate was found.
pub(super) fn roots(
    store: &dyn Store,
    extra: Vec<CertificateDer<'static>>,
) -> Result<RootCertStore, rustls::Error> {
    let reading = read(store)?;
    let unread = reading.unread_files();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(reading.certificates);
    for certificate in extra {
        roots.add(certificate)?;
    }
    match (roots.is_empty(), unread) {
        (true, None) => Err(refused("the platform trust store holds no certificate")),
        (true, Some(what)) => Err(refused(format!(
            "no certificate could be read from the platform trust store: {what}"
        ))),
        (false, None) => Ok(roots),
        (false, Some(what)) => {
            tracing::warn!(
                target: "axess::egress",
                error = %what,
                "a part of the platform's certificate files could not be read; the client \
                 trusts the roots that could"
            );
            Ok(roots)
        }
    }
}

/// A reading that says which roots are trusted, within the readings
/// [`PAUSES`] allows.
fn read(store: &dyn Store) -> Result<Reading, rustls::Error> {
    let mut pauses = PAUSES.into_iter();
    loop {
        let reading = store.read();
        let Some(what) = reading.unknown() else {
            return Ok(reading);
        };
        let Some(pause) = pauses.next() else {
            return Err(refused(format!(
                "the platform trust store could not be read: {what}"
            )));
        };
        store.pause(pause);
    }
}

fn refused(why: impl Into<String>) -> rustls::Error {
    rustls::Error::General(why.into())
}

#[cfg(test)]
mod tests;
