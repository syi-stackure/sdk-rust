use axum::{Router, body::Body, routing::get};
use http::{Request, header::SET_COOKIE};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use tower::ServiceExt;

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const USER: &str = r#"{"user_id":"u","account_id":"a","user_email":"user@example.com","user_first_name":"A","user_last_name":"B"}"#;

static RESPONSE: Mutex<String> = Mutex::new(String::new());

async fn cookies(response: &str) -> Vec<String> {
    *RESPONSE.lock().unwrap() = format!(r#"{{"authenticated":true,"user":{USER}{response}}}"#);
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(stackure::auth());
    let request = Request::builder()
        .uri("/")
        .header("host", "app.example.com")
        .header("x-forwarded-proto", "https")
        .header("cookie", format!("__Host-stackure_session={TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

#[test]
fn session_cookie_is_set_again_only_when_renewed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let body = RESPONSE.lock().unwrap().clone();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    unsafe {
        std::env::set_var("STACKURE_BASE_URL", format!("http://127.0.0.1:{port}"));
        std::env::set_var("STACKURE_APP_ID", TOKEN);
        std::env::set_var("STACKURE_APP_SECRET", "secret");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    assert_eq!(
        runtime.block_on(cookies(r#","renewed":true"#)),
        [format!(
            "__Host-stackure_session={TOKEN}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=34560000"
        )]
    );
    assert_eq!(runtime.block_on(cookies("")), Vec::<String>::new());
}
