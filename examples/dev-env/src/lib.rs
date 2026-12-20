//! What the examples share.
//!
//! - [`secure_cookies`]: whether the cookies carry `Secure`. The
//!   development-only [`INSECURE_COOKIES`] turns it off in a debug build,
//!   for a browser that refuses `Secure` cookies over plain HTTP, and is
//!   ignored by a release build. Either way, a set variable is reported.
//! - [`serve_beside`]: serve until the server stops or the background loop
//!   beside it does. A loop that panics, or returns, stops the process with
//!   its cause, rather than leaving a server that no longer purges or sweeps
//!   what the loop was there for.
//!
//! An application has its own configuration and its own way to supervise
//! its tasks; these are the examples', in one place.

use std::future::IntoFuture;
use tokio::task::{JoinError, JoinHandle};

/// The variable that asks for cookies without the `Secure` attribute, set to
/// `1`: for local development over plain HTTP with a browser or a host name
/// that refuses `Secure` cookies there. A session cookie sent over HTTP can
/// be read by anyone on the path, so only a debug build honours it.
pub const INSECURE_COOKIES: &str = "AXESS_DEV_INSECURE_COOKIES";

/// How the running binary was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Build {
    /// With debug assertions, as `cargo run` and `cargo test` build.
    Debug,
    /// Without them, as `cargo build --release` builds.
    Release,
}

impl Build {
    /// The build of the running binary.
    pub fn current() -> Self {
        if cfg!(debug_assertions) {
            Self::Debug
        } else {
            Self::Release
        }
    }
}

/// Whether the cookies carry `Secure`, read from [`INSECURE_COOKIES`] for
/// the running build: see [`secure_cookies_in`].
pub fn secure_cookies() -> bool {
    secure_cookies_in(
        Build::current(),
        std::env::var(INSECURE_COOKIES).ok().as_deref(),
    )
}

/// Whether the cookies carry `Secure` in `build` with [`INSECURE_COOKIES`]
/// set to `setting`: always, except in a debug build with the variable set
/// to `1`. A set variable is reported on standard error, whatever the log
/// filter: that cookies go without `Secure`, or that the variable was set
/// and is ignored, and why.
pub fn secure_cookies_in(build: Build, setting: Option<&str>) -> bool {
    match (setting, build) {
        (None, _) => true,
        (Some("1"), Build::Debug) => {
            eprintln!(
                "WARNING: {INSECURE_COOKIES}=1: cookies are sent WITHOUT the Secure attribute, \
                 over plain HTTP. Local development only; never set it behind a real host name."
            );
            false
        }
        (Some("1"), Build::Release) => {
            eprintln!(
                "WARNING: {INSECURE_COOKIES}=1 is ignored: a release build sends its cookies \
                 with the Secure attribute."
            );
            true
        }
        (Some(_), _) => {
            eprintln!(
                "WARNING: {INSECURE_COOKIES} is set, but not to 1: cookies are sent with the \
                 Secure attribute."
            );
            true
        }
    }
}

/// How a background loop ended. A loop runs for as long as the process
/// does, so any end is a fault.
#[derive(Debug)]
pub enum LoopEnd {
    /// The loop returned.
    Returned,
    /// The loop panicked, with this message.
    Panicked(String),
    /// The runtime cancelled the loop.
    Cancelled,
}

impl std::fmt::Display for LoopEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Returned => f.write_str("returned"),
            Self::Panicked(message) => write!(f, "panicked: {message}"),
            Self::Cancelled => f.write_str("was cancelled"),
        }
    }
}

impl From<Result<(), JoinError>> for LoopEnd {
    fn from(ended: Result<(), JoinError>) -> Self {
        match ended {
            Ok(()) => Self::Returned,
            Err(error) => match error.try_into_panic() {
                Ok(panic) => Self::Panicked(
                    panic
                        .downcast_ref::<&str>()
                        .map(|message| (*message).to_owned())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "with a payload that is not text".to_owned()),
                ),
                Err(_) => Self::Cancelled,
            },
        }
    }
}

/// Why [`serve_beside`] returned an error.
#[derive(Debug, thiserror::Error)]
pub enum Stopped {
    /// The server failed.
    #[error("the server stopped: {0}")]
    Server(#[source] std::io::Error),
    /// The background loop ended while the server ran.
    #[error("the {task} loop {cause}; the process stops with it")]
    Background {
        /// What the loop does, as the message names it.
        task: &'static str,
        /// How it ended.
        cause: LoopEnd,
    },
}

/// Run `server` (what `axum::serve` returns) until it ends, or until
/// `background`, the loop spawned beside it, does. The loop is aborted when
/// the server ends first; a loop that ends first, by a panic or by
/// returning, ends the serving with [`Stopped::Background`], naming it
/// `task`.
///
/// # Errors
///
/// [`Stopped::Server`] when the server fails, and [`Stopped::Background`]
/// when the loop ends before the server does.
pub async fn serve_beside<S>(
    server: S,
    task: &'static str,
    mut background: JoinHandle<()>,
) -> Result<(), Stopped>
where
    S: IntoFuture<Output = std::io::Result<()>>,
{
    tokio::select! {
        served = server.into_future() => {
            background.abort();
            served.map_err(Stopped::Server)
        }
        ended = &mut background => Err(Stopped::Background {
            task,
            cause: LoopEnd::from(ended),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that serves for ever.
    fn serving() -> std::future::Pending<std::io::Result<()>> {
        std::future::pending()
    }

    #[tokio::test]
    async fn a_loop_that_panics_stops_the_serving_with_its_message() {
        let background = tokio::spawn(async { panic!("the store is gone") });

        let stopped = serve_beside(serving(), "session purge", background).await;

        match stopped {
            Err(Stopped::Background {
                task,
                cause: LoopEnd::Panicked(message),
            }) => {
                assert_eq!(task, "session purge");
                assert_eq!(message, "the store is gone");
            }
            other => panic!("the serving went on or ended otherwise: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_loop_that_returns_stops_the_serving() {
        let background = tokio::spawn(async {});

        let stopped = serve_beside(serving(), "device sweep", background).await;

        assert!(
            matches!(
                stopped,
                Err(Stopped::Background {
                    cause: LoopEnd::Returned,
                    ..
                })
            ),
            "{stopped:?}"
        );
    }

    #[tokio::test]
    async fn a_server_that_ends_ends_the_loop() {
        let background = tokio::spawn(std::future::pending::<()>());
        let watch = background.abort_handle();

        let stopped = serve_beside(async { Ok(()) }, "session purge", background).await;

        assert!(stopped.is_ok(), "{stopped:?}");
        tokio::task::yield_now().await;
        assert!(watch.is_finished(), "the loop outlived the server");
    }

    #[tokio::test]
    async fn a_server_that_fails_is_the_error() {
        let background = tokio::spawn(std::future::pending::<()>());

        let stopped = serve_beside(
            async { Err(std::io::Error::other("the listener closed")) },
            "session purge",
            background,
        )
        .await;

        assert!(matches!(stopped, Err(Stopped::Server(_))), "{stopped:?}");
    }

    #[test]
    fn a_release_build_ignores_the_insecure_setting() {
        assert!(secure_cookies_in(Build::Release, Some("1")));
    }

    #[test]
    fn a_debug_build_honours_the_insecure_setting() {
        assert!(!secure_cookies_in(Build::Debug, Some("1")));
    }

    #[test]
    fn cookies_are_secure_without_the_setting_or_with_another_value() {
        for build in [Build::Debug, Build::Release] {
            assert!(secure_cookies_in(build, None), "{build:?} unset");
            assert!(secure_cookies_in(build, Some("0")), "{build:?} set to 0");
            assert!(
                secure_cookies_in(build, Some("true")),
                "{build:?} set to true"
            );
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_debug_test_build_reads_as_debug() {
        assert_eq!(Build::current(), Build::Debug);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn a_release_test_build_reads_as_release() {
        assert_eq!(Build::current(), Build::Release);
    }

    #[test]
    fn the_message_names_the_loop_and_its_end() {
        let stopped = Stopped::Background {
            task: "session purge",
            cause: LoopEnd::Panicked("the store is gone".to_owned()),
        };

        assert_eq!(
            stopped.to_string(),
            "the session purge loop panicked: the store is gone; the process stops with it"
        );
    }
}
