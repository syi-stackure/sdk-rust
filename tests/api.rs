#![cfg(feature = "axum")]

use axum::{Extension, Router, body::Body, body::to_bytes, routing::any};
use http::{HeaderMap, Request, header::LOCATION, header::SET_COOKIE};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::task::{Context, Poll};
use tower::ServiceExt;

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const SAME: (&str, &str) = ("sec-fetch-site", "same-origin");
const CLEARED: &str = "__Host-stackure_session=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0";
const PERSON: &str = r#"{"user_id":"u","account_id":"a","user_email":"user@example.com","user_first_name":"A","user_last_name":"B"}"#;

static ANSWER: Mutex<String> = Mutex::new(String::new());
static CALLS: Mutex<Vec<[String; 3]>> = Mutex::new(Vec::new());

fn base() -> &'static str {
    static BASE: OnceLock<String> = OnceLock::new();
    BASE.get_or_init(|| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        unsafe {
            std::env::set_var("STACKURE_BASE_URL", &base);
            std::env::set_var("STACKURE_APP_ID", TOKEN);
            std::env::set_var("STACKURE_APP_SECRET", "secret");
        }
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut line, mut authorization, mut length) = (String::new(), String::new(), 0);
                reader.read_line(&mut line).unwrap();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    match header.trim().split_once(": ") {
                        Some(("authorization", v)) => authorization = v.into(),
                        Some(("content-length", v)) => length = v.parse().unwrap(),
                        Some(_) => {}
                        None => break,
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let line = line.replace(" HTTP/1.1\r\n", "");
                let body = String::from_utf8(body).unwrap();
                CALLS.lock().unwrap().push([line, authorization, body]);
                let answer = ANSWER.lock().unwrap().clone();
                write!(stream, "HTTP/1.1 {answer}").unwrap();
            }
        });
        base
    })
}

fn stub(status: u16, headers: &str, body: &str) -> MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    base();
    CALLS.lock().unwrap().clear();
    *ANSWER.lock().unwrap() = format!(
        "{status} X\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    );
    turn
}

fn calls() -> Vec<[String; 3]> {
    CALLS.lock().unwrap().clone()
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn request(method: &str, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "app.example.com")
        .header("x-forwarded-proto", "https");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(body).unwrap()
}

fn session() -> String {
    format!("__Host-stackure_session={TOKEN}")
}

fn logout(method: &str, header: (&str, &str)) -> (String, Vec<String>) {
    let headers = [("cookie", session()), (header.0, header.1.to_owned())];
    let headers = headers.each_ref().map(|(n, v)| (*n, v.as_str()));
    let (parts, _) = request(method, "/logout", &headers, Body::empty()).into_parts();
    let response: http::Response<Body> = block_on(stackure::logout(&parts));
    let text = |v: &http::HeaderValue| v.to_str().unwrap().to_owned();
    let cookies = response.headers().get_all(SET_COOKIE).iter();
    (
        text(&response.headers()[LOCATION]),
        cookies.map(text).collect(),
    )
}

fn serve(layer: stackure::AuthLayer, request: Request<Body>) -> (u16, HeaderMap, String) {
    let page = |Extension(user): Extension<stackure::User>| async move { user.user_email };
    let app = Router::new()
        .route("/{*page}", any(page))
        .route("/", any(page))
        .layer(layer);
    block_on(async {
        let (parts, body) = app.oneshot(request).await.unwrap().into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        (parts.status.as_u16(), parts.headers, body)
    })
}

fn mcp(uri: &str, authorization: &str) -> (u16, HeaderMap, String) {
    let session = session();
    let headers = [
        ("cookie", session.as_str()),
        ("authorization", authorization),
    ];
    serve(
        stackure::mcp(),
        request("POST", uri, &headers, Body::empty()),
    )
}

struct Unsized(Body);

impl http_body::Body for Unsized {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.0).poll_frame(cx)
    }
}

fn signed_in() -> String {
    format!(r#"{{"authenticated":true,"user":{PERSON}}}"#)
}

#[test]
fn directory_page_keeps_people_cursor_and_total_and_errors_carry_status() {
    let people = || {
        let (parts, _) = request("GET", "/", &[("cookie", &session())], Body::empty()).into_parts();
        block_on(stackure::directory_users(
            &parts,
            &stackure::DirectoryOptions::default(),
        ))
    };
    let turn = stub(
        200,
        "x-next-cursor: next\r\nx-total-count: 7\r\n",
        &format!("[{PERSON}]"),
    );
    let page = people().unwrap();
    assert_eq!(page.items[0].user_id, "u");
    assert_eq!(
        (page.next_cursor.as_deref(), page.total),
        (Some("next"), Some(7))
    );
    drop(turn);
    let _turn = stub(429, "", "slow down");
    assert_eq!(people().unwrap_err().status_code(), Some(429));
}

#[test]
fn logout_ends_session_and_clears_cookie() {
    let _turn = stub(204, "", "");
    assert_eq!(
        logout("POST", SAME),
        (format!("{}/", base()), vec![CLEARED.into()])
    );
    let line = "POST /api/public/auth/sign-out".into();
    assert_eq!(calls(), [[line, format!("Bearer {TOKEN}"), String::new()]]);
}

#[test]
fn logout_from_another_site_or_link_signs_nobody_out() {
    let _turn = stub(204, "", "");
    for (method, header) in [
        ("POST", ("sec-fetch-site", "cross-site")),
        ("POST", ("origin", "https://evil.example")),
        ("GET", SAME),
    ] {
        assert_eq!(
            logout(method, header),
            (format!("{}/signout", base()), vec![])
        );
    }
    assert_eq!(calls().len(), 0);
}

#[test]
fn logout_clears_cookie_when_stackure_fails() {
    let _turn = stub(503, "", "");
    assert_eq!(
        logout("POST", SAME),
        (format!("{}/signout", base()), vec![CLEARED.into()])
    );
}

#[test]
fn mcp_lets_good_token_in_and_asks_about_endpoint_without_query() {
    let _turn = stub(200, "", &signed_in());
    let bearer = format!("Bearer {TOKEN}");
    let (status, _, body) = mcp("/mcp?secret=1", &bearer);
    assert_eq!((status, body.as_str()), (200, "user@example.com"));
    let line = format!(
        "GET /api/public/auth/session/validate?app_id={TOKEN}&mcp=https%3A%2F%2Fapp.example.com%2Fmcp"
    );
    assert_eq!(calls(), [[line, bearer, String::new()]]);
}

#[test]
fn mcp_turns_away_request_without_good_token() {
    let body = r#"{"authenticated":false,"www_authenticate":"Bearer x=\"y\""}"#;
    let _turn = stub(200, "", body);
    let bearer = format!("Bearer {TOKEN}");
    for authorization in ["", "Bearer bad", &bearer] {
        let (status, headers, body) = mcp("/mcp", authorization);
        assert_eq!(
            (status, &headers["www-authenticate"]),
            (401, &"Bearer x=\"y\"".parse().unwrap())
        );
        assert_eq!(body, r#"{"error":"unauthorized"}"#);
    }
    assert_eq!(
        calls().iter().map(|c| c[1].clone()).collect::<Vec<_>>(),
        ["", "", &bearer]
    );
}

#[test]
fn mcp_answers_503_when_check_fails() {
    let _turn = stub(429, "", "");
    let (status, _, body) = mcp("/mcp", &format!("Bearer {TOKEN}"));
    assert_eq!((status, body.as_str()), (503, r#"{"error":"unavailable"}"#));
}

#[test]
fn plain_session_cookie_is_not_read_over_https() {
    let _turn = stub(200, "", &signed_in());
    let cookie = format!("stackure_session={TOKEN}");
    let request = request("GET", "/", &[("cookie", &cookie)], Body::empty());
    assert_eq!(serve(stackure::auth(), request).0, 401);
    assert_eq!(calls().len(), 0);
}

#[test]
fn session_is_read_beside_planted_and_non_ascii_cookies() {
    let _turn = stub(204, "", "");
    let planted = b"__Host-stackure_session=22222222-2222-4222-8222-222222222222; ";
    let session = session();
    let cookies: [&[u8]; 5] = [
        b"a=\xe9; \xa0",
        planted,
        b"\xc2\xa0",
        planted,
        session.as_bytes(),
    ];
    let (mut parts, _) = request("POST", "/logout", &[SAME], Body::empty()).into_parts();
    parts
        .headers
        .insert("x-forwarded-proto", "https,http".parse().unwrap());
    let cookie = http::HeaderValue::from_bytes(&cookies.concat()).unwrap();
    parts.headers.insert("cookie", cookie);
    let _: http::Response<Body> = block_on(stackure::logout(&parts));
    assert_eq!(calls()[0][1], format!("Bearer {TOKEN}"));
}

#[test]
fn sign_in_post_without_length_is_read_up_to_4_kb() {
    let _turn = stub(200, "", &signed_in());
    let post = |form: String| {
        let body = Body::new(Unsized(Body::from(form)));
        let headers = [
            ("origin", base()),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        serve(stackure::auth(), request("POST", "/", &headers, body))
    };
    let (status, headers, _) = post(format!("session_token={TOKEN}"));
    assert_eq!((status, headers.contains_key(SET_COOKIE)), (303, true));
    let (status, headers, _) = post(format!("session_token={TOKEN}&a={}", "a".repeat(4096)));
    assert_eq!((status, headers.contains_key(SET_COOKIE)), (413, false));
}

#[test]
fn closed_organization_is_reported_deleted_only_after_success() {
    let events = r#"{"events":[{"id":"1","type":"org.closed","data":{"account_id":"good"}},{"id":"2","type":"org.closed","data":{"account_id":"bad"}}]}"#;
    let _turn = stub(200, "", events);
    let (sender, deleted) = mpsc::channel();
    block_on(async {
        stackure::on_org_closed(move |id| {
            let sender = sender.clone();
            async move {
                sender.send(id.clone()).unwrap();
                if id == "bad" {
                    Err("not deleted")
                } else {
                    Ok(())
                }
            }
        });
        for _ in 0..200 {
            if calls().len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    assert_eq!(deleted.try_iter().collect::<Vec<_>>(), ["good", "bad"]);
    let acks: Vec<_> = calls()
        .iter()
        .map(|c| serde_json::from_str::<serde_json::Value>(&c[2]).unwrap()["ack"].clone())
        .collect();
    assert_eq!(acks, [serde_json::Value::Null, serde_json::json!(["1"])]);
}
