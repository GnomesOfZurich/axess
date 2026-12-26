//! The test presenter: a browser's part in the double submit, for a test
//! that sends requests by hand.
//!
//! `GuardedAssembly::csrf_with_test_presenter` applies it directly outside
//! CSRF, so it runs after the session layer has dealt with the request's
//! session cookie: the token it presents is bound to the session the request
//! will run under (a live one, a fresh guest, or the guest an ended
//! session's cookie becomes), and no request is sent besides the test's own.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axess_rng::SecureRng;
use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request, Response, header};
use tower::{Layer, Service};

use super::CsrfConfig;
use super::presented::{is_form_urlencoded, is_state_changing};
use super::token::{TokenKey, mint_token};
use crate::session::cookies::cookie_pairs;
use crate::session::layer::SessionHandle;

/// What the presenter needs of a CSRF configuration: the names it presents
/// under and the key it mints with.
#[derive(Clone)]
pub(crate) struct PresenterLayer {
    header: Option<HeaderName>,
    cookie: Arc<str>,
    signing_key: Arc<TokenKey>,
    rng: Arc<dyn SecureRng>,
}

impl PresenterLayer {
    pub(crate) fn new(config: &CsrfConfig) -> Self {
        Self {
            // A header name the configuration holds that is no header name
            // presents nothing; CSRF then refuses the request, as it would
            // a browser's.
            header: HeaderName::from_bytes(config.header_name.as_bytes()).ok(),
            cookie: Arc::from(config.effective_cookie_name()),
            signing_key: config.signing_key.clone(),
            rng: config.rng.clone(),
        }
    }
}

impl<S> Layer<S> for PresenterLayer {
    type Service = PresenterService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PresenterService {
            inner,
            presenter: self.clone(),
        }
    }
}

/// The service [`PresenterLayer`] wraps a router in.
#[derive(Clone)]
pub(crate) struct PresenterService<S> {
    inner: S,
    presenter: PresenterLayer,
}

impl<S> Service<Request<Body>> for PresenterService<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let presenter = self.presenter.clone();
        let mut inner = self.inner.clone();
        std::mem::swap(&mut inner, &mut self.inner);
        Box::pin(async move {
            presenter.present(&mut req).await;
            let mut response = inner.call(req).await?;
            presenter.withhold_cookie(&mut response);
            Ok(response)
        })
    }
}

impl PresenterLayer {
    /// On an unsafe request with no header of the configuration's name and
    /// no form body, the header and the cookie a browser holding the
    /// session's token would send.
    async fn present(&self, req: &mut Request<Body>) {
        let Some(header) = &self.header else {
            return;
        };
        if !is_state_changing(req.method())
            || req.headers().contains_key(header)
            || is_form_urlencoded(req.headers())
        {
            return;
        }
        let Some(handle) = req.extensions().get::<SessionHandle>().cloned() else {
            return;
        };
        let key = *handle.0.read().await.session.key();
        let token = mint_token(key.as_bytes(), &self.signing_key, &*self.rng);
        let Ok(value) = HeaderValue::from_str(&token) else {
            return;
        };
        req.headers_mut().insert(header.clone(), value);
        let cookies = self.cookie_header(req.headers(), &token);
        if let Ok(cookies) = HeaderValue::from_bytes(cookies.as_bytes()) {
            req.headers_mut().insert(header::COOKIE, cookies);
        }
    }

    /// The request's cookies with the CSRF cookie set to `token`, in one
    /// `Cookie` header.
    fn cookie_header(&self, headers: &axum::http::HeaderMap, token: &str) -> String {
        let mut pairs: Vec<String> = cookie_pairs(headers)
            .filter(|(name, _)| *name != &*self.cookie)
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        pairs.push(format!("{}={token}", self.cookie));
        pairs.join("; ")
    }

    /// The response without the CSRF cookie, so its first `Set-Cookie` is
    /// the session's.
    fn withhold_cookie(&self, response: &mut Response<Body>) {
        let prefix = format!("{}=", self.cookie);
        let kept: Vec<HeaderValue> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter(|value| !value.as_bytes().starts_with(prefix.as_bytes()))
            .cloned()
            .collect();
        response.headers_mut().remove(header::SET_COOKIE);
        for value in kept {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    /// The presented cookie takes the place of every one of its name and
    /// leaves the request's others as they came, one with a value outside
    /// ASCII too.
    #[test]
    fn the_token_replaces_the_csrf_cookie_and_no_other() {
        let presenter = PresenterLayer::new(&CsrfConfig::new([7; 32]));
        let mut headers = HeaderMap::new();
        for field in [
            format!("axess.sid=abc; {}=old; theme=caf\u{e9}", presenter.cookie),
            format!("{}=older; x=1", presenter.cookie),
        ] {
            headers.append(
                header::COOKIE,
                HeaderValue::from_bytes(field.as_bytes()).unwrap(),
            );
        }
        assert_eq!(
            presenter.cookie_header(&headers, "new"),
            format!(
                "axess.sid=abc; theme=caf\u{e9}; x=1; {}=new",
                presenter.cookie
            )
        );
    }
}
