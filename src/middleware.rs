//! Session verification and the tower authentication middleware.

use std::future::Future;
use std::io::{Write, stderr, stdout};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::request::Parts;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Limited};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use tower::{Layer, Service};

use crate::client::{
    DevSignIn, cookie, cookie_name, exchange_code, form_value, is_https, note_failed_check,
    percent_decode, percent_encode, sign_out, validate_mcp, validate_token,
};
use crate::config::{
    CODE_COOKIE, CODE_MAX_AGE, CODE_PARAM, HOME_PAGE, MAX_HANDOFF_BODY, MAX_RETURN, RETURN_COOKIE,
    RETURN_MAX_AGE, SESSION_COOKIE, SESSION_COOKIE_MAX_AGE, SIGN_IN_PAGE, SIGN_OUT_PAGE,
    TOKEN_PARAM, VERIFIER_BYTES, VERIFIER_COOKIE, VERIFIER_MAX_AGE, base_url, origin,
};
use crate::errors::StackureError;
use crate::events::{knock_status, note_events};
use crate::types::{Session, User, VerifyError, VerifyResult};
use crate::validation::is_loopback_host;

/// Verify a request without returning an error.
///
/// Callers inspect `authenticated` and decide how to respond. Transport and
/// API failures come back as a 500 result.
///
/// # Example
///
/// ```no_run
/// # async fn example(parts: &http::request::Parts) {
/// let result = stackure::verify(parts).await;
/// if result.authenticated {
///     println!("{}", result.user.unwrap().user_email);
/// }
/// # }
/// ```
pub async fn verify(parts: &Parts) -> VerifyResult {
    check(parts, None).await.0
}

async fn check(parts: &Parts, dev: Option<&DevSignIn>) -> (VerifyResult, Option<String>) {
    let token = cookie(parts, SESSION_COOKIE);
    let (session, renewed) = match validate(&token, parts, dev).await {
        Ok(out) => out,
        Err(e) => {
            let error = Some(verify_failed(&e));
            return (
                VerifyResult {
                    error,
                    ..VerifyResult::default()
                },
                None,
            );
        }
    };

    let Some(user) = session.user.filter(|_| session.authenticated) else {
        let error = Some(VerifyError {
            code: 401,
            message: "Valid authentication required".into(),
            sign_in_url: session.sign_in_url,
        });
        return (
            VerifyResult {
                error,
                ..VerifyResult::default()
            },
            None,
        );
    };

    let result = VerifyResult {
        authenticated: true,
        user: Some(user),
        error: None,
    };
    (result, renewed.then(|| session_cookie(parts, &token)))
}

/// Validate the request's session against Stackure.
///
/// A request without a well-formed session token gets the sign-in URL
/// without a Stackure call.
///
/// Most callers want [`crate::verify`] or [`crate::auth`].
///
/// # Errors
///
/// Returns [`StackureError`] on invalid input, or any transport or API failure.
pub async fn validate_session(parts: &Parts) -> Result<Session, StackureError> {
    Ok(validate(&cookie(parts, SESSION_COOKIE), parts, None)
        .await?
        .0)
}

async fn validate(
    token: &str,
    parts: &Parts,
    dev: Option<&DevSignIn>,
) -> Result<(Session, bool), StackureError> {
    let out = validate_token(token, parts, dev).await?;
    note_events(out.events_waiting);
    Ok((out.session, out.renewed))
}

fn log_failed_call(what: &str, e: &StackureError) {
    let refused =
        matches!(e, StackureError::Validation(_)) || matches!(e.status_code(), Some(400..=499));
    let _ = if refused || note_failed_check() {
        writeln!(stderr(), "stackure: {what}: {e}")
    } else {
        writeln!(stdout(), "stackure: {what}: {e}")
    };
}

fn verify_failed(e: &StackureError) -> VerifyError {
    log_failed_call("verification error", e);
    VerifyError {
        code: 500,
        message: "Authentication verification failed".into(),
        sign_in_url: String::new(),
    }
}

/// The user attached by [`auth`] or [`mcp`], or `None` if the request was not
/// authenticated. In axum you can also take an `Extension<User>` directly.
#[must_use]
pub fn user_from_request(parts: &Parts) -> Option<&User> {
    parts.extensions.get::<User>()
}

fn host(parts: &Parts) -> &str {
    parts
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| parts.uri.authority().map(http::uri::Authority::as_str))
        .unwrap_or_default()
}

fn is_loopback(parts: &Parts) -> bool {
    is_loopback_host(host(parts))
}

fn cookie_header(parts: &Parts, name: &str, value: &str, max_age: i32) -> String {
    let name = cookie_name(parts, name);
    let secure = if is_https(parts) { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}; Max-Age={max_age}")
}

fn session_cookie(parts: &Parts, token: &str) -> String {
    cookie_header(parts, SESSION_COOKIE, token, SESSION_COOKIE_MAX_AGE)
}

fn with_cookies<B>(
    mut response: Response<B>,
    cookies: impl IntoIterator<Item = String>,
) -> Response<B> {
    for value in cookies.into_iter().filter_map(|c| c.parse().ok()) {
        response
            .headers_mut()
            .append(http::header::SET_COOKIE, value);
    }
    response
}

fn original_uri(parts: &Parts) -> &http::Uri {
    #[cfg(feature = "axum")]
    if let Some(original) = parts.extensions.get::<axum::extract::OriginalUri>() {
        return &original.0;
    }
    &parts.uri
}

fn self_url(parts: &Parts) -> &str {
    original_uri(parts)
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .filter(|p| p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\"))
        .unwrap_or("/")
}

fn is_page_visit(parts: &Parts) -> bool {
    parts.method == http::Method::GET
        && accepts_html(parts)
        && parts
            .headers
            .get("sec-fetch-dest")
            .is_none_or(|v| v == "document")
}

fn return_path(url: &str) -> Option<String> {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let token = format!("{TOKEN_PARAM}=");
    let kept: Vec<_> = query
        .split('&')
        .filter(|p| !p.starts_with(&token))
        .collect();
    let query = kept.join("&");
    let to = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    (to.starts_with('/')
        && !to.starts_with("//")
        && !to.starts_with("/\\")
        && to.bytes().all(|b| b.is_ascii_graphic())
        && percent_encode(&to).len() <= MAX_RETURN)
        .then_some(to)
}

fn keep_return(parts: &Parts) -> String {
    match return_path(self_url(parts)) {
        Some(to) => cookie_header(parts, RETURN_COOKIE, &percent_encode(&to), RETURN_MAX_AGE),
        None => cookie_header(parts, RETURN_COOKIE, "", 0),
    }
}

fn take_return(parts: &Parts) -> (Option<String>, Option<String>) {
    let kept = cookie(parts, RETURN_COOKIE);
    if kept.is_empty() || !is_page_visit(parts) {
        return (None, None);
    }
    let to = return_path(&percent_decode(&kept))
        .filter(|to| Some(to) != return_path(self_url(parts)).as_ref());
    (to, Some(cookie_header(parts, RETURN_COOKIE, "", 0)))
}

/// The `Origin` of a form POST, or `None` for any other request.
fn form_origin(parts: &Parts) -> Option<&str> {
    let form = parts.method == http::Method::POST
        && parts
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    form.then(|| {
        parts
            .headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    })
}

/// Base64url without padding.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    bytes.chunks(3).fold(String::new(), |mut out, chunk| {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0, |n, (i, &b)| n | (usize::from(b) << (16 - 8 * i)));
        out.extend((0..=chunk.len()).map(|i| char::from(ALPHABET[(n >> (18 - 6 * i)) & 63])));
        out
    })
}

fn verifier() -> Option<String> {
    let mut bytes = [0u8; VERIFIER_BYTES];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(base64url(&bytes))
}

fn dev_sign_in(parts: &Parts, verifier: &str) -> DevSignIn {
    let scheme = if is_https(parts) { "https" } else { "http" };
    DevSignIn {
        url: format!("{scheme}://{}{}", host(parts), self_url(parts)),
        challenge: base64url(digest(&SHA256, verifier.as_bytes()).as_ref()),
    }
}

fn redirect<B: From<Bytes>>(
    status: StatusCode,
    location: &str,
    cookies: impl IntoIterator<Item = String>,
) -> Response<B> {
    let response = Response::builder()
        .status(status)
        .header("location", location)
        .body(B::from(Bytes::new()))
        .expect("redirect response is always valid");
    with_cookies(response, cookies)
}

/// Stash the one-time code Stackure posted to a localhost page, or swap a
/// stashed one for a session; `None` when there is neither.
async fn local_sign_in<B: From<Bytes>>(parts: &Parts, posted: &str) -> Option<Response<B>> {
    if posted.len() == 64
        && posted
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        let stash = cookie_header(parts, CODE_COOKIE, posted, CODE_MAX_AGE);
        return Some(redirect(StatusCode::SEE_OTHER, self_url(parts), [stash]));
    }

    let code = cookie(parts, CODE_COOKIE);
    if code.is_empty() {
        return None;
    }
    let response = Response::builder()
        .header("set-cookie", cookie_header(parts, CODE_COOKIE, "", 0))
        .header("set-cookie", cookie_header(parts, VERIFIER_COOKIE, "", 0));

    let response = match exchange_code(&code, &cookie(parts, VERIFIER_COOKIE), parts).await {
        Ok(token) => response
            .status(StatusCode::SEE_OTHER)
            .header("location", self_url(parts))
            .header("set-cookie", session_cookie(parts, &token))
            .body(B::from(Bytes::new())),
        Err(e) => {
            let _ = writeln!(stdout(), "stackure: localhost sign-in failed: {e}");
            if accepts_html(parts) {
                response
                    .status(StatusCode::SEE_OTHER)
                    .header("location", failure_page("localhostFailed"))
                    .body(B::from(Bytes::new()))
            } else {
                response
                    .status(StatusCode::UNAUTHORIZED)
                    .header("content-type", "application/json")
                    .body(B::from(Bytes::from(
                        serde_json::json!({ "error": "localhost sign-in failed, reload to try again" })
                            .to_string(),
                    )))
            }
        }
    };
    Some(response.expect("sign-in response is always valid"))
}

fn accepts_html(parts: &Parts) -> bool {
    let accept = parts
        .headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    accept.contains("text/html") && !accept.contains("application/json")
}

fn failure_page(message: &str) -> String {
    let base = base_url();
    format!("{base}{SIGN_IN_PAGE}?state=error&message={message}")
}

fn refuse<B: From<Bytes>>(parts: &Parts, error: &VerifyError) -> Response<B> {
    if error.code == 500 && accepts_html(parts) {
        return Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header("location", failure_page("appUnavailable"))
            .body(B::from(Bytes::new()))
            .expect("redirect response is always valid");
    }
    Response::builder()
        .status(StatusCode::from_u16(error.code).unwrap_or(StatusCode::UNAUTHORIZED))
        .header("content-type", "application/json")
        .body(B::from(error_body(error)))
        .expect("error response is always valid")
}

fn error_body(error: &VerifyError) -> Bytes {
    let label = if error.code == 401 {
        "Unauthorized"
    } else {
        "Error"
    };
    Bytes::from(
        serde_json::json!({
            "error": label,
            "message": error.message,
            "sign_in_url": error.sign_in_url,
        })
        .to_string(),
    )
}

fn mcp_url(parts: &Parts) -> String {
    let host = host(parts);
    let scheme = if is_https(parts) { "https" } else { "http" };
    let path = original_uri(parts).path();
    format!("{scheme}://{host}{path}")
}

fn deny<B: From<Bytes>>(status: StatusCode, error: &str, challenge: Option<&str>) -> Response<B> {
    let mut response = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(challenge) = challenge {
        response = response.header(
            "www-authenticate",
            HeaderValue::from_str(challenge)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or(HeaderValue::from_static("Bearer")),
        );
    }
    response
        .body(B::from(Bytes::from(
            serde_json::json!({ "error": error }).to_string(),
        )))
        .expect("error response is always valid")
}

async fn answer_knock<B: From<Bytes>>(parts: &Parts) -> Option<Response<B>> {
    let signature = parts.headers.get("stackure-signature")?;
    if parts.method != http::Method::POST {
        return None;
    }
    let status = knock_status(signature.to_str().unwrap_or_default()).await;
    Some(match status {
        StatusCode::NO_CONTENT => {
            let mut response = Response::new(B::from(Bytes::new()));
            *response.status_mut() = status;
            response
        }
        StatusCode::UNAUTHORIZED => deny(status, "invalid signature", None),
        _ => deny(status, "closed organizations not deleted yet", None),
    })
}

fn same_origin_post(parts: &Parts) -> bool {
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .map(|v| v.to_str().unwrap_or_default())
    };
    let repeated = |name: &str| parts.headers.get_all(name).iter().nth(1).is_some();
    if parts.method != http::Method::POST
        || ["sec-fetch-site", "origin", "host"]
            .into_iter()
            .any(repeated)
    {
        return false;
    }
    if let Some(site) = header("sec-fetch-site") {
        return site == "same-origin";
    }
    let host = header("host").or_else(|| parts.uri.authority().map(http::uri::Authority::as_str));
    header("origin")
        .and_then(|origin| origin.split_once("://"))
        .zip(host)
        .is_some_and(|((scheme, origin), host)| {
            (scheme == "https" || !is_https(parts))
                && !host.is_empty()
                && origin.eq_ignore_ascii_case(host)
        })
}

/// End the user's access everywhere with a server-side call to Stackure,
/// clear the app's session cookie and redirect to Stackure.
///
/// Mount it for every method on the sign-out path. Trigger it with a form or
/// button that POSTs from the app's own page; a link or any other request is
/// sent to Stackure's sign-out page, where the user confirms, with no call
/// made and the cookie left in place.
///
/// A request counts as coming from the app's own page when it is a POST with
/// `Sec-Fetch-Site: same-origin` or, when that header is absent, with an
/// `Origin` whose host and port match `Host` and whose scheme is `https` if
/// the request arrived over HTTPS. A request that repeats `Sec-Fetch-Site`,
/// `Origin` or `Host` never counts.
///
/// If the call fails, the redirect goes to Stackure's sign-out page instead,
/// where the user can finish signing out.
///
/// Asynchronous: awaiting it yields the 303 [`Response`], never an error.
///
/// # Example
///
/// ```no_run
/// # use axum::{Router, routing::any};
/// async fn logout(parts: http::request::Parts) -> axum::response::Response {
///     stackure::logout(&parts).await
/// }
///
/// let app: Router = Router::new().route("/logout", any(logout));
/// ```
#[must_use]
pub async fn logout<B: Default>(parts: &Parts) -> Response<B> {
    let mut response = Response::builder().status(StatusCode::SEE_OTHER);
    let mut path = SIGN_OUT_PAGE;
    if same_origin_post(parts) {
        match sign_out(parts).await {
            Ok(()) => path = HOME_PAGE,
            Err(e) => log_failed_call("sign-out error", &e),
        }
        response = response.header("set-cookie", cookie_header(parts, SESSION_COOKIE, "", 0));
    }
    response
        .header("location", format!("{}{path}", base_url()))
        .body(B::default())
        .expect("logout response is always valid")
}

/// Middleware that enforces authentication, for any tower stack: axum,
/// tonic or hyper.
///
/// Completes Stackure's sign-in handoff by validating the posted
/// `session_token` and storing it as a `stackure_session` cookie on your
/// domain, `__Host-stackure_session` over https. On success the user is
/// inserted into the request extensions (read it back with
/// [`user_from_request`]). Browser requests get redirected to
/// sign-in on 401, and to a Stackure page that says sign-in couldn't be
/// confirmed when the check fails; API requests get JSON.
///
/// On `localhost` or `127.0.0.1` with the app's development secret, sign-in
/// returns to the page that asked for it: Stackure posts a one-time code
/// there, and the layer swaps it for a session using the secret and a check
/// value it keeps in a cookie. Only app admins of the organization that added
/// the app can sign in this way.
///
/// # Example
///
/// ```no_run
/// # use axum::{Router, routing::get};
/// # let app: Router = Router::new().route("/admin", get(|| async {}));
/// let app = app.layer(stackure::auth());
/// ```
#[must_use]
pub fn auth() -> AuthLayer {
    AuthLayer { mcp: false }
}

/// Middleware that protects an MCP route, for any tower stack: axum, tonic
/// or hyper.
///
/// AI clients sign users in through Stackure and send the credential it issues
/// as `Authorization: Bearer`. The layer checks that credential against
/// Stackure on every request, with the same app secret as [`auth`]; cookies
/// are ignored. On success the user is inserted into the request extensions,
/// exactly as [`auth`] does. Every other answer is JSON, never a redirect and
/// never a cookie: 401 with the `WWW-Authenticate` challenge from Stackure
/// when not signed in, 503 when the check itself fails.
///
/// The MCP endpoint must be served from the same site as the app's registered
/// URL unless an MCP URL is set for the app in Stackure.
///
/// # Example
///
/// ```no_run
/// # use axum::{Router, routing::any};
/// # let app: Router = Router::new().route("/mcp", any(|| async {}));
/// let app = app.layer(stackure::mcp());
/// ```
#[must_use]
pub fn mcp() -> AuthLayer {
    AuthLayer { mcp: true }
}

/// The tower [`Layer`] returned by [`auth`] and [`mcp`].
#[derive(Clone, Debug)]
pub struct AuthLayer {
    mcp: bool,
}

impl<S> Layer<S> for AuthLayer {
    type Service = Auth<S>;

    fn layer(&self, inner: S) -> Auth<S> {
        Auth {
            inner,
            mcp: self.mcp,
        }
    }
}

/// The tower [`Service`] produced by [`AuthLayer`].
#[derive(Clone, Debug)]
pub struct Auth<S> {
    inner: S,
    mcp: bool,
}

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S, ReqB, ResB> Service<Request<ReqB>> for Auth<S>
where
    S: Service<Request<ReqB>, Response = Response<ResB>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqB: Body<Data = Bytes> + From<Bytes> + Send + 'static,
    ReqB::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    ResB: From<Bytes> + Send + 'static,
{
    type Response = Response<ResB>;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqB>) -> Self::Future {
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let mcp = self.mcp;

        Box::pin(async move {
            let (mut parts, body) = req.into_parts();

            if let Some(response) = answer_knock(&parts).await {
                return Ok(response);
            }

            if mcp {
                let session = match validate_mcp(&mcp_url(&parts), &parts).await {
                    Ok(session) => session,
                    Err(e) => {
                        log_failed_call("verification error", &e);
                        return Ok(deny(StatusCode::SERVICE_UNAVAILABLE, "unavailable", None));
                    }
                };
                note_events(session.events_waiting);
                let Some(user) = session.user.filter(|_| session.authenticated) else {
                    return Ok(deny(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        Some(&session.www_authenticate),
                    ));
                };
                parts.extensions.insert(user);
                return inner.call(Request::from_parts(parts, body)).await;
            }

            let local = is_loopback(&parts);
            let from = form_origin(&parts);
            let handoff = from == Some(origin());
            let stash = local && (handoff || from == Some("null"));

            let (mut token, mut code) = (String::new(), String::new());
            let long = body.size_hint().lower() > MAX_HANDOFF_BODY as u64;
            let body = if (handoff || stash) && !long {
                let Ok(bytes) = Limited::new(body, MAX_HANDOFF_BODY).collect().await else {
                    return Ok(deny(StatusCode::PAYLOAD_TOO_LARGE, "too large", None));
                };
                let bytes = bytes.to_bytes();
                let form = String::from_utf8_lossy(&bytes);
                if handoff {
                    token = form_value(&form, TOKEN_PARAM);
                }
                if stash {
                    code = form_value(&form, CODE_PARAM);
                }
                ReqB::from(bytes)
            } else {
                body
            };

            if !token.is_empty() {
                match validate(&token, &parts, None).await {
                    Ok((s, _)) if s.authenticated => {
                        let session = session_cookie(&parts, &token);
                        return Ok(redirect(StatusCode::SEE_OTHER, self_url(&parts), [session]));
                    }
                    Ok(_) => {}
                    Err(e) => return Ok(refuse(&parts, &verify_failed(&e))),
                }
            }

            if local {
                if let Some(response) = local_sign_in(&parts, &code).await {
                    return Ok(response);
                }
            }

            let verifier = if local { verifier() } else { None };
            let dev = verifier.as_deref().map(|v| dev_sign_in(&parts, v));
            let (result, renewal) = check(&parts, dev.as_ref()).await;

            if let Some(error) = result.error.filter(|_| !result.authenticated) {
                if error.code == 401 && accepts_html(&parts) && !error.sign_in_url.is_empty() {
                    let kept = match verifier {
                        Some(v) => {
                            Some(cookie_header(&parts, VERIFIER_COOKIE, &v, VERIFIER_MAX_AGE))
                        }
                        None => (!local && is_page_visit(&parts)).then(|| keep_return(&parts)),
                    };
                    return Ok(redirect(StatusCode::FOUND, &error.sign_in_url, kept));
                }
                return Ok(refuse(&parts, &error));
            }

            let (to, cleared) = take_return(&parts);
            let cookies = renewal.into_iter().chain(cleared);
            if let Some(to) = to {
                return Ok(redirect(StatusCode::SEE_OTHER, &to, cookies));
            }
            if let Some(user) = result.user {
                parts.extensions.insert(user);
            }
            let response = inner.call(Request::from_parts(parts, body)).await?;
            Ok(with_cookies(response, cookies))
        })
    }
}
