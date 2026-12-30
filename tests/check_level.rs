#![cfg(feature = "axum")]

use axum::{Router, body::Body, routing::any};
use http::Request;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;
use tower::ServiceExt;

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const PERSON: &str = r#"{"authenticated":true,"user":{"user_id":"u","account_id":"a","user_email":"user@example.com","user_first_name":"A","user_last_name":"B"}}"#;
const CHILD: &str = "CHECK_LEVEL_CHILD";
const FAILED: &str = "stackure: verification error: ";
const STEPS: [(&str, u64, u16, &str); 14] = [
    ("refused app", 0, 403, "stderr"),
    ("unknown app", 0, 400, "stderr"),
    ("over the rate limit", 0, 429, "stderr"),
    ("first 5xx, a refusal long before", 61, 500, "stdout"),
    ("5xx for under a minute", 59, 500, "stdout"),
    ("visitor without a session", 0, NO_SESSION, ""),
    ("5xx for over a minute", 2, 500, "stderr"),
    ("refused in an outage", 0, 403, "stderr"),
    ("5xx after a refusal", 0, 500, "stderr"),
    ("answered", 0, 200, ""),
    ("5xx after an answer", 0, 500, "stdout"),
    ("timeout", 0, TIMEOUT, "stdout"),
    ("network failure", 0, NETWORK, "stdout"),
    ("answered again", 0, 200, ""),
];
const NO_SESSION: u16 = 0;
const TIMEOUT: u16 = 1;
const NETWORK: u16 = 2;

static ANSWER: Mutex<u16> = Mutex::new(0);

fn stub() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut unanswered = Vec::new();
        for mut stream in listener.incoming().flatten() {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let answer = *ANSWER.lock().unwrap();
            match answer {
                TIMEOUT => unanswered.push(stream),
                NETWORK => drop(stream),
                status => write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{PERSON}",
                    PERSON.len()
                )
                .unwrap(),
            }
        }
    });
    base
}

async fn check_each_step() {
    let route = || Router::new().route("/", any(|| async {}));
    for (kind, app) in [
        ("auth", route().layer(stackure::auth())),
        ("mcp", route().layer(stackure::mcp())),
    ] {
        for (name, seconds, answer, _) in STEPS {
            if kind == "mcp" && answer == NO_SESSION {
                continue;
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(seconds)).await;
            tokio::time::resume();
            *ANSWER.lock().unwrap() = answer;
            println!("\n== {kind}, {name}");
            eprintln!("\n== {kind}, {name}");
            let mut request = Request::builder()
                .uri("/")
                .header("host", "app.example.com")
                .header("x-forwarded-proto", "https");
            if answer != NO_SESSION {
                request = request.header("cookie", format!("__Host-stackure_session={TOKEN}"));
            }
            let request = request.body(Body::empty()).unwrap();
            app.clone().oneshot(request).await.unwrap();
        }
    }
}

fn failed_lines(output: &[u8], step: &str) -> usize {
    let output = String::from_utf8_lossy(output);
    let lines = output.split(&format!("== {step}\n")).nth(1).unwrap();
    lines.split("\n== ").next().unwrap().matches(FAILED).count()
}

#[test]
fn failed_check_is_on_stderr_only_when_it_is_refused_or_lasts() {
    if std::env::var(CHILD).is_ok() {
        unsafe { std::env::set_var("STACKURE_BASE_URL", stub()) };
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(check_each_step());
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "failed_check_is_on_stderr_only_when_it_is_refused_or_lasts",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("STACKURE_APP_ID", TOKEN)
        .env("STACKURE_APP_SECRET", "secret")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    for kind in ["auth", "mcp"] {
        for (name, _, answer, stream) in STEPS {
            if kind == "mcp" && answer == NO_SESSION {
                continue;
            }
            let step = format!("{kind}, {name}");
            let logged = (
                failed_lines(&output.stdout, &step),
                failed_lines(&output.stderr, &step),
            );
            let expected = (
                usize::from(stream == "stdout"),
                usize::from(stream == "stderr"),
            );
            assert_eq!(logged, expected, "{step}");
        }
    }
}

#[test]
fn unset_app_id_is_on_stderr_at_once() {
    if std::env::var(CHILD).is_ok() {
        let (parts, ()) = Request::new(()).into_parts();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(stackure::verify(&parts));
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unset_app_id_is_on_stderr_at_once",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env_remove("STACKURE_APP_ID")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains(FAILED));
}
