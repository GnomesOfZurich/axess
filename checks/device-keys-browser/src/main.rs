//! Runs a real browser against the browser front-end of the device keys and
//! exits non-zero naming each case that went another way. The manifest says
//! how to run it and why it is a crate of its own.

mod cases;
mod chromium;
mod site;

use std::process::ExitCode;

/// Why a case failed or could not run.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    /// The browser is not named.
    #[error("AXESS_CHROMIUM names no browser; set it to the path of a Chromium or Chrome binary")]
    NoBrowser,
    /// The browser did not start, or did not answer on its own port.
    #[error("the browser: {0}")]
    Browser(String),
    /// The loopback server could not be set up.
    #[error("the server: {0}")]
    Server(String),
    /// Nothing the case waited for was seen in time. Holds what was seen.
    #[error("waited in vain for {what}; the server saw:\n{seen}")]
    Missing {
        /// What was waited for.
        what: String,
        /// Every request up to then, one a line.
        seen: String,
    },
    /// Something was seen and it was the wrong thing.
    #[error("{what}; the server saw:\n{seen}")]
    Wrong {
        /// What was wrong.
        what: String,
        /// Every request up to then, one a line.
        seen: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let Some(browser) = std::env::var_os("AXESS_CHROMIUM").filter(|path| !path.is_empty()) else {
        eprintln!("REFUSED: {}", Fault::NoBrowser);
        return ExitCode::FAILURE;
    };
    let mut wrong = 0;
    let all = cases::all();
    let count = all.len();
    // One after the other: a case waits for what a browser does on its own
    // time, and browsers starting beside each other would stretch that.
    for (name, run) in all {
        match run(browser.clone().into()).await {
            Ok(note) => println!("ok    {name}{note}"),
            Err(fault) => {
                wrong += 1;
                eprintln!("WRONG {name}: {fault}");
            }
        }
    }
    if wrong == 0 {
        println!("device keys in a browser: {count} cases, each as expected");
        return ExitCode::SUCCESS;
    }
    eprintln!("device keys in a browser: {wrong} of {count} cases wrong");
    ExitCode::FAILURE
}
