//! The cases: what a browser is taken through, and what the server must have
//! seen of it.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tempfile::TempDir;

use crate::Fault;
use crate::chromium::{Chromium, Setup};
use crate::site::{PROOF_COOKIE, Seen, Site, TITLE};

/// What a case answers: a remark for the report.
type Outcome = Pin<Box<dyn Future<Output = Result<String, Fault>>>>;

/// A case: its name, and what it does with the browser it is given.
type Case = (&'static str, fn(PathBuf) -> Outcome);

/// Every case.
pub fn all() -> Vec<Case> {
    vec![
        (
            "a browser registers a key and its session is bound",
            |browser| Box::pin(registers(browser)),
        ),
        (
            "copied cookies without the proof are a guest's",
            |browser| Box::pin(copied_cookies(browser)),
        ),
        (
            "a proof cookie close to its end is refreshed beside a request",
            |browser| Box::pin(refreshes_ahead(browser)),
        ),
        (
            "a request without its proof cookie waits for a refresh",
            |browser| Box::pin(refreshes_first(browser)),
        ),
        (
            "a restarted browser signs the challenge it is handed",
            |browser| Box::pin(restarts(browser)),
        ),
        (
            "a refresh path that fails leaves a guest who can say why, and the session",
            |browser| Box::pin(outage(browser)),
        ),
        (
            "a browser that spent its signatures says so and keeps its session",
            |browser| Box::pin(quota(browser)),
        ),
        (
            "a site on the list may start a refresh, and another may not",
            |browser| Box::pin(initiators(browser)),
        ),
        (
            "a browser takes a changed list over with its next refresh",
            |browser| Box::pin(changed_initiators(browser)),
        ),
        (
            "a key outlives the sign-out and binds the next sign-in",
            |browser| Box::pin(signs_in_again(browser)),
        ),
        (
            "a revoked device ends its registration and the next gets a key",
            |browser| Box::pin(revoked(browser)),
        ),
    ]
}

/// A browser on an application of its own.
struct Visit {
    site: Site,
    setup: Setup,
    browser: Chromium,
    pages: AtomicU32,
    /// Removed with everything the browser wrote.
    profile: TempDir,
}

impl Visit {
    async fn begin(program: PathBuf, proof_ttl: Duration) -> Result<Self, Fault> {
        let site = Site::serve(|config| config.with_proof_ttl(proof_ttl)).await?;
        let profile = TempDir::new().map_err(|error| Fault::Browser(error.to_string()))?;
        let setup = Setup {
            program,
            profile: profile.path().to_owned(),
            trusted_key: site.trusted_key.clone(),
        };
        let browser = Chromium::start(&setup).await?;
        Ok(Self {
            site,
            setup,
            browser,
            pages: AtomicU32::new(0),
            profile,
        })
    }

    /// End the browser once it has written its registration, and start it on
    /// the same profile.
    async fn restart(self) -> Result<Self, Fault> {
        self.browser
            .wrote_registration(&self.setup, self.site.config.refresh_path())
            .await?;
        self.browser.end().await?;
        let browser = Chromium::start(&self.setup).await?;
        Ok(Self { browser, ..self })
    }

    /// End the browser and remove its profile.
    async fn finish(self) -> Result<(), Fault> {
        self.browser.end().await?;
        // The browser's helper processes outlive it by a moment and may
        // still write to the profile.
        let mut left = 50;
        while let Err(error) = std::fs::remove_dir_all(self.profile.path()) {
            if left == 0 {
                return Err(Fault::Browser(error.to_string()));
            }
            left -= 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }

    /// Open `path` and answer the request, with its place in the record.
    async fn open(&self, path: &str) -> Result<(usize, Seen), Fault> {
        self.open_through(path, |target| format!("{}{target}", self.site.origin))
            .await
    }

    /// Whom the page is served to when a page of `host`, another site, sends
    /// the browser there.
    async fn sent_by(&self, host: &str) -> Result<String, Fault> {
        let other = self.site.origin_of(host);
        let (_, seen) = self
            .open_through("/page", |target| format!("{other}/link?{target}"))
            .await?;
        Ok(seen.served.unwrap_or_default())
    }

    /// Open the address `through` makes of `path` with a query of its own,
    /// and answer the request for it, with its place in the record.
    async fn open_through(
        &self,
        path: &str,
        through: impl FnOnce(&str) -> String,
    ) -> Result<(usize, Seen), Fault> {
        // A query of its own names this one visit in the record.
        let visit = self.pages.fetch_add(1, Ordering::Relaxed);
        let target = format!("{path}?visit={visit}");
        self.browser.open(&through(&target), TITLE).await?;
        let line = format!("GET {target}");
        self.site.wait(0, &line, |seen| seen.line == line).await
    }

    /// Sign in and wait until the browser has registered a key.
    async fn sign_in(&self) -> Result<(), Fault> {
        let before = self.site.seen().len();
        self.open("/sign-in").await?;
        self.open("/page").await?;
        let registration = format!("POST {}", self.site.config.registration_path());
        let (_, seen) = self
            .site
            .wait(before, "a registration", |seen| seen.line == registration)
            .await?;
        self.site.check(
            seen.status == 200 && seen.signed,
            "the registration was refused",
        )
    }

    /// Open the page and hold it to whom it is served.
    async fn page_for(&self, whom: &str) -> Result<(usize, Seen), Fault> {
        let (place, seen) = self.open("/page").await?;
        self.site.check(
            seen.served.as_deref() == Some(whom),
            &format!("the last page was not served to {whom}"),
        )?;
        Ok((place, seen))
    }

    /// The refreshes among the requests from `from` up to `to`.
    fn refreshes(&self, from: usize, to: usize) -> Vec<Seen> {
        let line = self.refresh_line();
        let seen = self.site.seen();
        seen[from..to]
            .iter()
            .filter(|seen| seen.line == line)
            .cloned()
            .collect()
    }

    fn refresh_line(&self) -> String {
        format!("POST {}", self.site.config.refresh_path())
    }
}

/// The default. It is longer than any case, so that a refresh has the reason
/// the case gives it.
const LONG: Duration = Duration::from_secs(600);

async fn registers(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    let version = visit.browser.version().await?;
    visit.sign_in().await?;
    let (_, seen) = visit.page_for("bound").await?;
    visit
        .site
        .check(seen.proof_cookie, "the browser kept no proof cookie")?;
    let offers = visit.site.seen().iter().filter(|seen| seen.offered).count();
    visit
        .site
        .check(offers == 1, "a key was not offered once")?;
    let curves = visit.site.curves().await?;
    visit
        .site
        .check(curves.len() == 1, "the user has not one device key")?;
    visit.finish().await?;
    Ok(format!(" ({version}, a key on {})", curves.join(" and ")))
}

async fn copied_cookies(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    let (_, seen) = visit.page_for("bound").await?;
    let (proof, long_lived): (Vec<&str>, Vec<&str>) = seen
        .cookies
        .split("; ")
        .partition(|pair| pair.starts_with(PROOF_COOKIE));
    visit.site.check(
        proof.len() == 1 && long_lived.len() >= 2,
        "the browser did not send its session, its device and one proof",
    )?;
    let site = &visit.site;
    let whole = site.served_on(&seen.cookies).await?;
    site.check(whole == "bound", "a whole copy is worth its proof's life")?;
    let copy = site.served_on(&long_lived.join("; ")).await?;
    site.check(
        copy == "unproven",
        "a copy of the long-lived cookies was served",
    )?;
    visit.page_for("bound").await?;
    visit.finish().await?;
    Ok(String::new())
}

async fn refreshes_ahead(browser: PathBuf) -> Result<String, Fault> {
    // Less than the two minutes at which a browser refreshes ahead.
    let visit = Visit::begin(browser, Duration::from_secs(100)).await?;
    visit.sign_in().await?;
    // A proof cookie names its end in whole seconds: one minted in the same
    // second as the last is the same cookie.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let before = visit.site.seen().len();
    let (_, first) = visit.page_for("bound").await?;
    let line = visit.refresh_line();
    let (place, refresh) = visit
        .site
        .wait(before, "a refresh ahead of the end", |seen| {
            seen.line == line
        })
        .await?;
    visit.site.check(
        refresh.status == 200 && refresh.signed && refresh.proof_cookie,
        "the first refresh did not sign the challenge of the registration",
    )?;
    // The page did not wait for the refresh, and the next one may be sent
    // before the browser has kept the new cookie.
    let mut renewed = false;
    for _ in 0..3 {
        let (_, next) = visit.page_for("bound").await?;
        renewed = next.cookies != first.cookies;
        if renewed {
            break;
        }
    }
    visit.site.check(renewed, "the refresh changed no cookie")?;
    // The second one signs the challenge the first refresh handed out.
    let (_, second) = visit
        .site
        .wait(place + 1, "a second refresh", |seen| seen.line == line)
        .await?;
    visit.site.check(
        second.status == 200 && second.signed,
        "the second refresh did not sign the challenge of the first",
    )?;
    visit.finish().await?;
    Ok(String::new())
}

async fn refreshes_first(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    let (dropped, _) = visit.open("/drop-proof").await?;
    let (served, page) = visit.page_for("bound").await?;
    visit
        .site
        .check(page.proof_cookie, "the page came without a proof cookie")?;
    let refreshes = visit.refreshes(dropped, served);
    visit.site.check(
        refreshes.len() == 1 && refreshes[0].status == 200 && refreshes[0].signed,
        "the page was not preceded by one refresh that signed",
    )?;
    visit.finish().await?;
    Ok(String::new())
}

async fn restarts(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    let (dropped, _) = visit.open("/drop-proof").await?;
    let visit = visit.restart().await?;
    let (served, _) = visit.page_for("bound").await?;
    let refreshes: Vec<(u16, bool)> = visit
        .refreshes(dropped, served)
        .iter()
        .map(|seen| (seen.status, seen.signed))
        .collect();
    visit.site.check(
        refreshes == [(403, false), (200, true)],
        "the refresh was not one without a proof, answered 403, and one that signed",
    )?;
    visit.finish().await?;
    Ok(String::new())
}

async fn outage(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    visit.page_for("bound").await?;
    visit.site.fail_refreshes(true);
    visit.open("/drop-proof").await?;
    visit.page_for("unproven: server_error").await?;
    visit.site.fail_refreshes(false);
    visit.page_for("bound").await?;
    visit.finish().await?;
    Ok(String::new())
}

/// The nine minutes until a browser signs again are not waited for: what is
/// seen is that it stops at the sixth signature, and that nothing is lost.
async fn quota(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    let mut signed = 1;
    let last = loop {
        let (_, before) = visit.page_for("bound").await?;
        visit.open("/drop-proof").await?;
        let (_, page) = visit.open("/page").await?;
        if page.served.as_deref() != Some("bound") {
            // The proof cookie the browser held before is still in its life.
            let served = visit.site.served_on(&before.cookies).await?;
            visit
                .site
                .check(served == "bound", "the session was lost with the proof")?;
            break page;
        }
        signed += 1;
        visit
            .site
            .check(signed <= 6, "the browser signed more often than it says")?;
    };
    visit.site.check(
        signed == 6 && last.served.as_deref() == Some("unproven: quota_exceeded"),
        "the browser did not stop at its sixth signature and say why",
    )?;
    visit.finish().await?;
    Ok(String::new())
}

async fn initiators(browser: PathBuf) -> Result<String, Fault> {
    let mut visit = Visit::begin(browser, LONG).await?;
    visit
        .site
        .reconfigure(|config| config.with_refresh_initiators(["friend.example"]))?;
    visit.sign_in().await?;
    for (host, whom) in [("friend.example", "bound"), ("other.example", "unproven")] {
        visit.open("/drop-proof").await?;
        let served = visit.sent_by(host).await?;
        visit.site.check(
            served == whom,
            &format!("a page {host} sent the browser to was served to {served}, not {whom}"),
        )?;
        visit.page_for("bound").await?;
    }
    visit.finish().await?;
    Ok(String::new())
}

async fn changed_initiators(browser: PathBuf) -> Result<String, Fault> {
    let mut visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    for (named, whom) in [(&["friend.example"][..], "bound"), (&[][..], "unproven")] {
        visit
            .site
            .reconfigure(|config| config.with_refresh_initiators(named))?;
        // The refresh that hands the browser the list as it is now.
        visit.open("/drop-proof").await?;
        visit.page_for("bound").await?;
        visit.open("/drop-proof").await?;
        let served = visit.sent_by("friend.example").await?;
        visit.site.check(
            served == whom,
            &format!("under the list {named:?} the page was served to {served}, not {whom}"),
        )?;
    }
    visit.finish().await?;
    Ok(String::new())
}

async fn signs_in_again(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    visit.page_for("bound").await?;
    visit.open("/sign-out").await?;
    visit.page_for("guest").await?;
    let before = visit.site.seen().len();
    visit.open("/sign-in").await?;
    // The session is bound once its first request has named the device, so
    // the page after that one is the first served to a bound session.
    visit.open("/page").await?;
    visit.page_for("bound").await?;
    visit.site.check(
        visit.site.seen()[before..].iter().all(|seen| !seen.offered),
        "a key was offered to a browser that has one",
    )?;
    visit.finish().await?;
    Ok(String::new())
}

async fn revoked(browser: PathBuf) -> Result<String, Fault> {
    let visit = Visit::begin(browser, LONG).await?;
    visit.sign_in().await?;
    visit.page_for("bound").await?;
    visit.site.revoke_devices().await?;
    let (dropped, _) = visit.open("/drop-proof").await?;
    let (served, _) = visit.page_for("unproven").await?;
    let refreshes = visit.refreshes(dropped, served);
    visit.site.check(
        refreshes.len() == 1 && refreshes[0].status == 200,
        "the page was not preceded by the refresh that ends the registration",
    )?;
    // The browser has dropped the registration: another page starts none.
    let (again, _) = visit.page_for("unproven").await?;
    visit.site.check(
        visit.refreshes(served, again).is_empty(),
        "a registration that was ended was refreshed",
    )?;
    visit.sign_in().await?;
    visit.page_for("bound").await?;
    visit.finish().await?;
    Ok(String::new())
}
