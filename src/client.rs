//! HTTP layer for the Stackure SDK, built directly on hyper.

use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use bytes::Bytes;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::time::Instant;

use crate::config::{
    DIRECTORY_TEAMS_PATH, DIRECTORY_USERS_PATH, EVENTS_PATH, EXCHANGE_PATH, MAGIC_LINK_PATH,
    MAX_CHECK_OUTAGE, MAX_OUTAGE_GAP, MAX_RETRIES, PLATFORM_COOKIE, REQUEST_TIMEOUT, RETRY_DELAY,
    SESSION_COOKIE, SIGN_IN_PAGE, SIGN_OUT_PATH, VALIDATE_PATH, app_id, app_secret,
    required_base_url,
};
use crate::errors::{INVALID_SESSION, StackureError};
use crate::types::{
    DirectoryOptions, DirectoryPage, DirectoryUser, MagicLinkResponse, Session, Team, User,
};
use crate::validation::{is_uuid, validate_email};

struct Outage {
    since: Instant,
    last_failure: Instant,
    answered: bool,
}

static OUTAGE: Mutex<Option<Outage>> = Mutex::new(None);

pub(crate) fn note_failed_check() -> bool {
    let mut outage = OUTAGE.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let since = outage
        .as_ref()
        .filter(|o| !o.answered || now - o.last_failure <= MAX_OUTAGE_GAP)
        .map_or(now, |o| o.since);
    *outage = Some(Outage {
        since,
        last_failure: now,
        answered: false,
    });
    now - since > MAX_CHECK_OUTAGE
}

fn note_answered_check() {
    if let Some(outage) = &mut *OUTAGE.lock().unwrap_or_else(PoisonError::into_inner) {
        outage.answered = true;
    }
}

type HttpsClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

struct SharedClient {
    https: HttpsConnector<HttpConnector>,
    client: HttpsClient,
    generation: u64,
}

fn new_client(https: &HttpsConnector<HttpConnector>) -> HttpsClient {
    Client::builder(TokioExecutor::new()).build(https.clone())
}

fn shared_client() -> Result<MutexGuard<'static, SharedClient>, StackureError> {
    static CLIENT: OnceLock<Result<Mutex<SharedClient>, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_provider_and_native_roots(rustls::crypto::aws_lc_rs::default_provider())
                .map_err(|e| format!("no native root certificates found: {e}"))?
                .https_or_http()
                .enable_http1()
                .build();
            Ok(Mutex::new(SharedClient {
                client: new_client(&https),
                https,
                generation: 0,
            }))
        })
        .as_ref()
        .map(|c| c.lock().unwrap_or_else(PoisonError::into_inner))
        .map_err(|e| StackureError::Network(e.clone()))
}

fn current_client() -> Result<(HttpsClient, u64), StackureError> {
    let shared = shared_client()?;
    Ok((shared.client.clone(), shared.generation))
}

fn renew_client(generation: u64) -> Result<(HttpsClient, u64), StackureError> {
    let mut shared = shared_client()?;
    if shared.generation == generation {
        shared.client = new_client(&shared.https);
        shared.generation += 1;
    }
    Ok((shared.client.clone(), shared.generation))
}

#[derive(Default)]
struct CallOpts<'a> {
    body: Option<Vec<u8>>,
    query: Option<String>,
    token: &'a str,
    bearer: &'a str,
    with_secret: bool,
    status_only: bool,
    ua: &'a str,
    ip: &'a str,
}

async fn send_once(
    client: &HttpsClient,
    method: &Method,
    url: &str,
    o: &CallOpts<'_>,
    secret: &str,
) -> Result<(u16, HeaderMap, Bytes), StackureError> {
    let mut builder = Request::builder().method(method).uri(url);
    if o.body.is_some() {
        builder = builder.header("content-type", "application/json");
    } else if method == Method::POST {
        builder = builder.header("content-length", "0");
    }
    if !secret.is_empty() {
        builder = builder.header("x-app-secret", secret);
    }

    let cookie = if o.token.is_empty() {
        String::new()
    } else {
        format!("{PLATFORM_COOKIE}={}", o.token)
    };
    let bearer = if o.bearer.is_empty() {
        String::new()
    } else {
        format!("Bearer {}", o.bearer)
    };
    for (name, value) in [
        ("authorization", bearer.as_str()),
        ("user-agent", o.ua),
        ("stackure-client-ip", o.ip),
        ("cookie", cookie.as_str()),
    ] {
        if let Some(Ok(v)) = (!value.is_empty()).then(|| HeaderValue::from_str(value)) {
            builder = builder.header(name, v);
        }
    }

    let body = Full::new(Bytes::from(o.body.clone().unwrap_or_default()));
    let req = builder
        .body(body)
        .map_err(|e| StackureError::Network(format!("failed to create request: {e}")))?;

    let response = client
        .request(req)
        .await
        .map_err(|e| StackureError::Network(format!("network request failed: {e}")))?;

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    if o.status_only {
        return Ok((status, headers, Bytes::new()));
    }
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|_| StackureError::Network("failed to read response body".into()))?
        .to_bytes();
    Ok((status, headers, bytes))
}

async fn send(
    method: &Method,
    path: &str,
    o: &CallOpts<'_>,
) -> Result<(HeaderMap, Bytes), StackureError> {
    let base = required_base_url()?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let secret = if o.bearer.is_empty() || o.with_secret {
        app_secret()?
    } else {
        app_secret().unwrap_or_default()
    };
    let (mut client, mut generation) = current_client()?;
    let url = match &o.query {
        Some(q) => format!("{base}{path}?{q}"),
        None => format!("{base}{path}"),
    };

    let mut attempt = 0;
    loop {
        let has_retry = *method == Method::GET && attempt < MAX_RETRIES;
        let now = Instant::now();
        let try_deadline = if has_retry {
            now + deadline.saturating_duration_since(now) / (MAX_RETRIES - attempt + 1)
        } else {
            deadline
        };
        let res =
            tokio::time::timeout_at(try_deadline, send_once(&client, method, &url, o, secret))
                .await;
        let retry = has_retry && deadline.saturating_duration_since(Instant::now()) > RETRY_DELAY;
        match res {
            Err(_) if !has_retry => {
                renew_client(generation)?;
                return Err(StackureError::Timeout(format!(
                    "request timed out after {}s",
                    REQUEST_TIMEOUT.as_secs()
                )));
            }
            Err(_) => {}
            Ok(Ok((status, headers, bytes))) if status < 500 || !retry => {
                return check_status(status, &bytes).map(|()| (headers, bytes));
            }
            Ok(Err(e)) if !retry => return Err(e),
            Ok(_) => tokio::time::sleep(RETRY_DELAY).await,
        }
        attempt += 1;
        (client, generation) = renew_client(generation)?;
    }
}

async fn request(
    method: &Method,
    path: &str,
    o: CallOpts<'_>,
) -> Result<serde_json::Value, StackureError> {
    let (_, bytes) = send(method, path, &o).await?;
    json(&bytes)
}

fn json(bytes: &[u8]) -> Result<serde_json::Value, StackureError> {
    serde_json::from_str(&String::from_utf8_lossy(bytes))
        .map_err(|_| StackureError::Network("invalid JSON response from server".into()))
}

fn check_status(status: u16, bytes: &[u8]) -> Result<(), StackureError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let text = String::from_utf8_lossy(bytes);
    let body = if text.is_empty() {
        "unknown error"
    } else {
        &text
    };
    Err(match status {
        401 => StackureError::Auth(body.to_string()),
        403 => StackureError::Forbidden(body.to_string()),
        _ => StackureError::Network(format!("api error ({status}): {body}")),
    })
}

/// The client's address: first `X-Forwarded-For` entry, else the peer address.
///
/// The peer address is read from axum's `ConnectInfo<SocketAddr>` (with the
/// default `axum` feature) or from a bare `SocketAddr` in the request
/// extensions. Behind a proxy, `X-Forwarded-For` is what matters.
#[must_use]
pub fn client_ip(parts: &Parts) -> String {
    let forwarded = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|first| !first.is_empty());
    if let Some(first) = forwarded {
        return first.to_string();
    }
    peer_addr(parts).map_or_else(String::new, |a| a.ip().to_string())
}

#[cfg(feature = "axum")]
fn peer_addr(parts: &Parts) -> Option<std::net::SocketAddr> {
    parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0)
        .or_else(|| parts.extensions.get::<std::net::SocketAddr>().copied())
}

#[cfg(not(feature = "axum"))]
fn peer_addr(parts: &Parts) -> Option<std::net::SocketAddr> {
    parts.extensions.get::<std::net::SocketAddr>().copied()
}

/// Whether the browser's connection is secure, by the request's scheme or
/// `X-Forwarded-Proto`.
pub fn is_https(parts: &Parts) -> bool {
    let secure = |s: &str| s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss");
    parts.uri.scheme_str().is_some_and(secure)
        || parts
            .headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok()?.split(',').next())
            .is_some_and(|v| secure(v.trim()))
}

/// `name` as the browser keeps it, with `__Host-` over https.
pub fn cookie_name(parts: &Parts, name: &str) -> String {
    let prefix = if is_https(parts) { "__Host-" } else { "" };
    format!("{prefix}{name}")
}

/// Read a single cookie off the request, or `""` if absent.
#[must_use]
pub fn cookie(parts: &Parts, name: &str) -> String {
    let name = cookie_name(parts, name);
    parts
        .headers
        .get_all("cookie")
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .find_map(|part| {
            let part = String::from_utf8_lossy(part);
            let (key, value) = part.split_once('=')?;
            let blank = [' ', '\t'];
            (key.trim_matches(blank) == name)
                .then(|| value.trim_matches(blank).trim_matches('"').to_string())
        })
        .unwrap_or_default()
}

fn bearer(parts: &Parts) -> &str {
    parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .filter(|token| is_uuid(token))
        .unwrap_or_default()
}

/// Read `name` out of an `application/x-www-form-urlencoded` string.
#[must_use]
pub fn form_value(encoded: &str, name: &str) -> String {
    encoded
        .split('&')
        .find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (percent_decode(key) == name).then(|| percent_decode(value))
        })
        .unwrap_or_default()
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let decoded = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(b) = decoded {
                    out.push(b);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

/// Send a passwordless sign-in email for the app in `STACKURE_APP_ID`.
///
/// # Errors
///
/// Returns [`StackureError`] on invalid input, or any transport or API failure.
pub async fn send_magic_link(email: &str) -> Result<MagicLinkResponse, StackureError> {
    validate_email(email)?;
    let body = serde_json::json!({ "user_email": email, "app_id": app_id()? });

    let data = request(
        &Method::POST,
        MAGIC_LINK_PATH,
        CallOpts {
            body: Some(serde_json::to_vec(&body).unwrap_or_default()),
            ..CallOpts::default()
        },
    )
    .await?;

    serde_json::from_value(data)
        .map_err(|_| StackureError::Network("unexpected API response format".into()))
}

/// Where a localhost sign-in returns, and the challenge for the verifier the
/// browser keeps in a cookie.
pub(crate) struct DevSignIn {
    pub(crate) url: String,
    pub(crate) challenge: String,
}

/// Validate an explicit session `token` for the browser that sent `parts`,
/// returning the session, the `events_waiting` count and whether the call
/// renewed the session.
///
/// With `dev`, the call is made even without a well-formed token, so the
/// sign-in URL returns to `dev.url`.
///
/// # Errors
///
/// Returns [`StackureError`] on invalid input, or any transport or API failure.
pub async fn validate_token(
    token: &str,
    parts: &Parts,
    dev: Option<&DevSignIn>,
) -> Result<Validated, StackureError> {
    let app_id = app_id()?;

    if !is_uuid(token) && dev.is_none() {
        return Ok(Validated {
            session: Session {
                sign_in_url: format!("{}{SIGN_IN_PAGE}?app_id={app_id}", required_base_url()?),
                ..Session::default()
            },
            events_waiting: 0,
            renewed: false,
        });
    }

    let mut query = format!("app_id={app_id}");
    if let Some(dev) = dev {
        use std::fmt::Write as _;
        let _ = write!(
            query,
            "&return={}&challenge={}",
            percent_encode(&dev.url),
            percent_encode(&dev.challenge)
        );
    }
    let (_, out) = get_with_session::<Validated>(
        VALIDATE_PATH,
        query,
        if is_uuid(token) { token } else { "" },
        parts,
    )
    .await?;
    note_answered_check();
    Ok(out)
}

#[derive(serde::Deserialize)]
pub(crate) struct Validated {
    #[serde(flatten)]
    pub(crate) session: Session,
    #[serde(default)]
    pub(crate) events_waiting: u64,
    #[serde(default)]
    pub(crate) renewed: bool,
}

/// Swap a one-time localhost sign-in `code` and its `verifier` for a session
/// token. Never retried: the code is single-use.
pub(crate) async fn exchange_code(
    code: &str,
    verifier: &str,
    parts: &Parts,
) -> Result<String, StackureError> {
    let body = serde_json::json!({ "app_id": app_id()?, "code": code, "verifier": verifier });

    let data = request(
        &Method::POST,
        EXCHANGE_PATH,
        CallOpts {
            body: Some(serde_json::to_vec(&body).unwrap_or_default()),
            ua: parts
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
            ip: &client_ip(parts),
            ..CallOpts::default()
        },
    )
    .await?;

    data.get("session_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| is_uuid(token))
        .map(String::from)
        .ok_or_else(|| StackureError::Network("invalid exchange response".into()))
}

/// List the users in the caller's Stackure organization who can open the
/// app, one page at a time, for pickers and sharing.
///
/// Authenticated by the request's session cookie, so call it from a route
/// behind [`crate::auth`]; MCP bearer tokens are not accepted. A request
/// without a well-formed session token gets [`StackureError::Auth`] without a
/// Stackure call.
///
/// # Example
///
/// ```no_run
/// # async fn example(parts: &http::request::Parts) -> Result<(), stackure::StackureError> {
/// let mut opts = stackure::DirectoryOptions {
///     query: Some("ada".into()),
///     ..Default::default()
/// };
/// loop {
///     let page = stackure::directory_users(parts, &opts).await?;
///     for user in &page.items {
///         println!("{}", user.user_email);
///     }
///     let Some(next) = page.next_cursor else { break };
///     opts.cursor = Some(next);
/// }
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`StackureError::Auth`] when there is no valid session or the app
/// secret is wrong, or any other [`StackureError`] on invalid input or a
/// transport or API failure.
pub async fn directory_users(
    parts: &Parts,
    opts: &DirectoryOptions,
) -> Result<DirectoryPage<DirectoryUser>, StackureError> {
    directory(DIRECTORY_USERS_PATH, parts, opts).await
}

/// List the teams in the caller's Stackure organization that have the app,
/// one page at a time: every team when the app is available to everyone,
/// otherwise the teams it's shared with.
///
/// Authenticated like [`directory_users`].
///
/// # Example
///
/// ```no_run
/// # async fn example(parts: &http::request::Parts) -> Result<(), stackure::StackureError> {
/// let opts = stackure::DirectoryOptions {
///     limit: Some(50),
///     ..Default::default()
/// };
/// let page = stackure::directory_teams(parts, &opts).await?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Same as [`directory_users`].
pub async fn directory_teams(
    parts: &Parts,
    opts: &DirectoryOptions,
) -> Result<DirectoryPage<Team>, StackureError> {
    directory(DIRECTORY_TEAMS_PATH, parts, opts).await
}

async fn directory<T: serde::de::DeserializeOwned>(
    path: &str,
    parts: &Parts,
    o: &DirectoryOptions,
) -> Result<DirectoryPage<T>, StackureError> {
    use std::fmt::Write as _;
    let mut query = format!("app_id={}", app_id()?);
    let token = cookie(parts, SESSION_COOKIE);
    if !is_uuid(&token) {
        return Err(StackureError::Auth(INVALID_SESSION.into()));
    }
    for (name, value) in [("q", &o.query), ("cursor", &o.cursor)] {
        if let Some(v) = value.as_deref().filter(|v| !v.is_empty()) {
            let _ = write!(query, "&{name}={}", percent_encode(v));
        }
    }
    if let Some(n) = o.limit.filter(|&n| n != 0) {
        let _ = write!(query, "&limit={n}");
    }
    for id in &o.ids {
        let _ = write!(query, "&id={}", percent_encode(id));
    }

    let (headers, items) = get_with_session(path, query, &token, parts).await?;
    let header = |name| {
        headers
            .get(name)
            .and_then(|v: &HeaderValue| v.to_str().ok())
    };
    Ok(DirectoryPage {
        items,
        next_cursor: header("x-next-cursor")
            .filter(|v| !v.is_empty())
            .map(String::from),
        total: header("x-total-count").and_then(|v| v.parse().ok()),
    })
}

async fn get_with_session<T: serde::de::DeserializeOwned>(
    path: &str,
    query: String,
    token: &str,
    parts: &Parts,
) -> Result<(HeaderMap, T), StackureError> {
    let (headers, bytes) = send(
        &Method::GET,
        path,
        &CallOpts {
            query: Some(query),
            token,
            ua: parts
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
            ip: &client_ip(parts),
            ..CallOpts::default()
        },
    )
    .await?;

    serde_json::from_value(json(&bytes)?)
        .map(|data| (headers, data))
        .map_err(|_| StackureError::Network("unexpected API response format".into()))
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub(crate) struct McpSession {
    pub(crate) authenticated: bool,
    pub(crate) user: Option<User>,
    pub(crate) www_authenticate: String,
    pub(crate) events_waiting: u64,
}

/// Validate an MCP request's `Authorization: Bearer` credential against
/// Stackure, for the MCP endpoint at the public URL `url`.
///
/// The call is made with or without a well-formed credential, so a caller who
/// is not signed in always gets the `WWW-Authenticate` challenge. Cookies are
/// never sent.
pub(crate) async fn validate_mcp(url: &str, parts: &Parts) -> Result<McpSession, StackureError> {
    let app_id = app_id()?;

    let data = request(
        &Method::GET,
        VALIDATE_PATH,
        CallOpts {
            query: Some(format!("app_id={app_id}&mcp={}", percent_encode(url))),
            bearer: bearer(parts),
            with_secret: true,
            ua: parts
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
            ip: &client_ip(parts),
            ..CallOpts::default()
        },
    )
    .await?;

    let session = serde_json::from_value(data)
        .map_err(|_| StackureError::Network("unexpected API response format".into()))?;
    note_answered_check();
    Ok(session)
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub(crate) struct AppEvents {
    pub(crate) events: Vec<AppEvent>,
    pub(crate) more: bool,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub(crate) struct AppEvent {
    pub(crate) id: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) data: AppEventData,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub(crate) struct AppEventData {
    pub(crate) account_id: String,
}

/// Acknowledge the events in `ack`, then take up to `max_events` more for
/// the app in `STACKURE_APP_ID`. Taken events are held for 5 minutes.
pub(crate) async fn take_events(
    ack: &[String],
    max_events: u32,
) -> Result<AppEvents, StackureError> {
    let body = serde_json::json!({
        "app_id": app_id()?,
        "ack": (!ack.is_empty()).then_some(ack),
        "max_events": max_events,
    });

    let data = request(
        &Method::POST,
        EVENTS_PATH,
        CallOpts {
            body: Some(serde_json::to_vec(&body).unwrap_or_default()),
            ..CallOpts::default()
        },
    )
    .await?;

    serde_json::from_value(data)
        .map_err(|_| StackureError::Network("unexpected API response format".into()))
}

/// End the access of the user behind the request's session token, everywhere.
///
/// The app secret is sent too when it's set; without it the call still goes
/// out. A request without a well-formed session token returns `Ok` without a
/// Stackure call. A 2xx status alone is success: the response body is never
/// read. The call runs on its own task, so it completes even if the caller is
/// dropped while it is in flight.
pub(crate) async fn sign_out(parts: &Parts) -> Result<(), StackureError> {
    let token = cookie(parts, SESSION_COOKIE);
    if !is_uuid(&token) {
        return Ok(());
    }
    let ua = parts
        .headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let ip = client_ip(parts);

    tokio::spawn(async move {
        send(
            &Method::POST,
            SIGN_OUT_PATH,
            &CallOpts {
                bearer: &token,
                status_only: true,
                ua: &ua,
                ip: &ip,
                ..CallOpts::default()
            },
        )
        .await
        .map(drop)
    })
    .await
    .unwrap_or_else(|e| Err(StackureError::Network(format!("sign-out task failed: {e}"))))
}
