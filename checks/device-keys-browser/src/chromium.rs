//! A Chromium with a profile directory, driven over its own HTTP port: it
//! opens a page in a new tab, and it is asked to end.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

use crate::Fault;

/// How long the browser has to start, and to end.
const PATIENCE: Duration = Duration::from_secs(30);

/// The two switches a browser needs here: the protocol, which is on by
/// default only where the platform has a key store it uses, and keys kept in
/// software, which Chromium offers for manual testing.
const FEATURES: &str = "--enable-features=DeviceBoundSessions,EnableBoundSessionCredentialsSoftwareKeysForManualTesting";

/// What every browser of a case is started with.
#[derive(Clone)]
pub struct Setup {
    /// The binary.
    pub program: PathBuf,
    /// The profile directory; a second start on it is the same browser after
    /// a restart.
    pub profile: PathBuf,
    /// The base64 SHA-256 of the server certificate's public key, the one
    /// certificate the browser takes without a chain.
    pub trusted_key: String,
}

/// A running browser.
pub struct Chromium {
    child: Child,
    port: u16,
}

fn fault(what: &str) -> impl Fn(std::io::Error) -> Fault + '_ {
    move |error| Fault::Browser(format!("{what}: {error}"))
}

impl Chromium {
    /// Start it and wait until it answers on the port it chose.
    pub async fn start(setup: &Setup) -> Result<Self, Fault> {
        let port_file = setup.profile.join("DevToolsActivePort");
        if port_file.exists() {
            tokio::fs::remove_file(&port_file)
                .await
                .map_err(fault("the port file of the last start"))?;
        }
        let child = Command::new(&setup.program)
            .arg("--headless=new")
            // The pages are this process's own, on the loopback address, and
            // a CI container has no user namespace for the sandbox.
            .arg("--no-sandbox")
            .arg("--no-first-run")
            .arg("--disable-gpu")
            .arg("--disable-background-networking")
            .arg("--remote-debugging-port=0")
            .arg("--host-resolver-rules=MAP *.example 127.0.0.1")
            .arg("--no-proxy-server")
            .arg(format!("--user-data-dir={}", setup.profile.display()))
            .arg(format!(
                "--ignore-certificate-errors-spki-list={}",
                setup.trusted_key
            ))
            .arg(FEATURES)
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(fault("start"))?;
        let port = tokio::time::timeout(PATIENCE, written_port(&port_file))
            .await
            .map_err(|_| Fault::Browser("it opened no port of its own".into()))?;
        Ok(Self { child, port })
    }

    /// Its product name and version.
    pub async fn version(&self) -> Result<String, Fault> {
        text_of(&self.ask("GET", "/json/version").await?, "Browser")
    }

    /// Open `url` in a new tab, as a person does who types an address: the
    /// request has no initiator. Wait until the tab shows a page of that
    /// `title`, by when the browser has taken in the answer's headers, and
    /// close it.
    pub async fn open(&self, url: &str, title: &str) -> Result<(), Fault> {
        let tab = self.ask("PUT", &format!("/json/new?{url}")).await?;
        let id = text_of(&tab, "id")?;
        let shown = async {
            loop {
                let tabs = self.ask("GET", "/json/list").await?;
                let done = tabs.as_array().is_some_and(|tabs| {
                    tabs.iter()
                        .any(|tab| tab["id"] == id.as_str() && tab["title"] == title)
                });
                if done {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(PATIENCE, shown)
            .await
            .map_err(|_| Fault::Browser(format!("it did not show {url}")))??;
        self.send("GET", &format!("/json/close/{id}")).await?;
        Ok(())
    }

    /// Wait until the profile holds a registration refreshed at `path`. The
    /// browser writes it a few seconds after it is made, and one that ends
    /// before then starts again without it.
    pub async fn wrote_registration(&self, setup: &Setup, path: &str) -> Result<(), Fault> {
        let file = setup.profile.join("Default").join("Device Bound Sessions");
        let written = async {
            loop {
                if let Ok(bytes) = tokio::fs::read(&file).await
                    && bytes
                        .windows(path.len())
                        .any(|part| part == path.as_bytes())
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(PATIENCE, written)
            .await
            .map_err(|_| Fault::Browser(format!("it did not write {}", file.display())))
    }

    /// Ask it to end as a logout of the desktop does, so it writes its
    /// profile, and wait until it has.
    pub async fn end(mut self) -> Result<(), Fault> {
        let Some(id) = self.child.id() else {
            return Err(Fault::Browser("it had ended by itself".into()));
        };
        Command::new("kill")
            .args(["-TERM", &id.to_string()])
            .status()
            .await
            .map_err(fault("kill"))?;
        tokio::time::timeout(PATIENCE, self.child.wait())
            .await
            .map_err(|_| Fault::Browser("it did not end".into()))?
            .map_err(fault("wait"))?;
        Ok(())
    }

    /// One request to its own port, answered with JSON.
    async fn ask(&self, method: &str, target: &str) -> Result<serde_json::Value, Fault> {
        let body = self.send(method, target).await?;
        serde_json::from_str(&body)
            .map_err(|error| Fault::Browser(format!("{method} {target}: {error}: {body}")))
    }

    /// One request to its own port, and the body of the answer.
    async fn send(&self, method: &str, target: &str) -> Result<String, Fault> {
        let exchange = async {
            let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await?;
            let request = format!(
                "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await?;
            let mut answer = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let read = stream.read(&mut chunk).await?;
                answer.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&answer);
                if let Some(body) = whole_body(&text) {
                    return Ok(body.to_owned());
                }
                if read == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
            }
        };
        tokio::time::timeout(PATIENCE, exchange)
            .await
            .map_err(|_| Fault::Browser(format!("no answer to {method} {target}")))?
            .map_err(fault("its port"))
    }
}

/// The text a member of `answer` holds.
fn text_of(answer: &serde_json::Value, member: &str) -> Result<String, Fault> {
    answer[member]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| Fault::Browser(format!("it names no {member}: {answer}")))
}

/// The body of an answer, once it is as long as its `Content-Length` says:
/// the browser leaves the connection open.
fn whole_body(answer: &str) -> Option<&str> {
    let (head, body) = answer.split_once("\r\n\r\n")?;
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, length)| length.trim().parse::<usize>().ok())?;
    (body.len() >= length).then_some(body)
}

/// The port a browser writes to the first line of its profile's port file
/// once it listens.
async fn written_port(file: &Path) -> u16 {
    loop {
        if let Ok(text) = tokio::fs::read_to_string(file).await
            && let Some((port, _)) = text.split_once('\n')
            && let Ok(port) = port.parse()
        {
            return port;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
