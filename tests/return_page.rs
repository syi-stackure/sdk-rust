#![cfg(feature = "axum")]

use axum::{Router, body::Body, routing::get};
use http::{Request, header::LOCATION, header::SET_COOKIE};
use std::io::{Read, Write};
use std::net::TcpListener;
use tower::ServiceExt;

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const PAGE: &str = "text/html,application/xhtml+xml,*/*;q=0.8";
const API: &str = "application/json";
const DEEP: &str = "/app/orders?a=1&b=%3B%2F";
const KEPT: &str = "%2Fapp%2Forders%3Fa%3D1%26b%3D%253B%252F";
const CLEARED: &str = "__Host-stackure_return=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0";
const BODY: &str = r#"{"authenticated":true,"user":{"user_id":"u","account_id":"a","user_email":"user@example.com","user_first_name":"A","user_last_name":"B"}}"#;

type Answer = (u16, String, Vec<String>);

async fn send(method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Answer {
    let routes = Router::new()
        .route("/", get(|| async { "ok" }).post(|| async { "ok" }))
        .route("/{*page}", get(|| async { "ok" }).post(|| async { "ok" }))
        .layer(stackure::auth());
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "app.example.com")
        .header("x-forwarded-proto", "https");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::from(body.to_owned())).unwrap();
    let response = Router::new()
        .nest("/app", routes)
        .oneshot(request)
        .await
        .unwrap();
    let text = |v: &http::HeaderValue| v.to_str().unwrap().to_owned();
    (
        response.status().as_u16(),
        response
            .headers()
            .get(LOCATION)
            .map(text)
            .unwrap_or_default(),
        response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(text)
            .collect(),
    )
}

async fn visit(uri: &str, accept: &str, kept: &str) -> Answer {
    let session = format!("__Host-stackure_session={TOKEN}");
    let kept = format!("__Host-stackure_return={kept}");
    let headers = [("accept", accept), ("cookie", &kept), ("cookie", &session)];
    send("GET", uri, &headers, "").await
}

async fn check(base: &str) {
    let sign_in = format!("{base}/sign-in/magic-link?app_id={TOKEN}");
    let cleared = || vec![CLEARED.to_owned()];
    let with_token = format!("/app/orders?a=1&session_token={TOKEN}&b=%3B%2F");
    let keep = format!(
        "__Host-stackure_return={KEPT}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=600"
    );
    assert_eq!(
        send("GET", &with_token, &[("accept", PAGE)], "").await,
        (302, sign_in.clone(), vec![keep])
    );

    let form = [
        ("origin", base),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let (status, to, _) = send("POST", "/app", &form, &format!("session_token={TOKEN}")).await;
    assert_eq!((status, to.as_str()), (303, "/app"));
    assert_eq!(
        visit("/app", PAGE, KEPT).await,
        (303, DEEP.into(), cleared())
    );
    assert_eq!(
        visit(DEEP, PAGE, KEPT).await,
        (200, String::new(), cleared())
    );
    assert_eq!(visit("/app", API, KEPT).await, (200, String::new(), vec![]));

    let long = format!("/app/{}", "a".repeat(2048));
    for bad in [
        "%2F%2Fevil.example",
        "%2F%5Cevil.example",
        "%2F%09%2Fevil.example",
        "https%3A%2F%2Fevil.example",
        "%",
        &long,
    ] {
        let answer = visit("/app", PAGE, bad).await;
        assert_eq!(answer, (200, String::new(), cleared()), "{bad}");
    }
    assert_eq!(
        send("GET", &long, &[("accept", PAGE)], "").await,
        (302, sign_in.clone(), cleared())
    );

    for dest in ["empty", "iframe"] {
        let headers = [("accept", PAGE), ("sec-fetch-dest", dest)];
        let answer = send("GET", DEEP, &headers, "").await;
        assert_eq!(answer, (302, sign_in.clone(), vec![]), "{dest}");
    }
    assert_eq!(
        send("POST", DEEP, &[("accept", PAGE)], "").await,
        (302, sign_in, vec![])
    );
    assert_eq!(send("GET", DEEP, &[("accept", API)], "").await.2, [""; 0]);
}

#[test]
fn page_that_started_sign_in_comes_back_once_and_only_within_the_app() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            );
        }
    });
    unsafe {
        std::env::set_var("STACKURE_BASE_URL", &base);
        std::env::set_var("STACKURE_APP_ID", TOKEN);
        std::env::set_var("STACKURE_APP_SECRET", "secret");
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(check(&base));
}
