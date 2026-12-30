#![cfg(feature = "axum")]

use axum::{Router, body::Body, response::Response, routing::any};
use http::{Request, StatusCode};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use tower::ServiceExt;

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const PERSON: &str = r#"{"authenticated":true,"user":{"user_id":"u","account_id":"a","user_email":"user@example.com","user_first_name":"A","user_last_name":"B"}}"#;
const CHILD: &str = "CHECK_LEVEL_CHILD";
const FAILED: &str = "stackure: ";
type Step = (&'static str, u64, u16, &'static str);
const CHECKS: &[Step] = &[
    ("refused app", 0, 403, "stderr"),
    ("unknown app", 0, 400, "stderr"),
    ("over the rate limit", 0, 429, "stderr"),
    ("first 5xx, a refusal long before", 601, 500, "stdout"),
    ("answered in an outage", 30, 200, ""),
    ("5xx for under a minute", 20, 500, "stdout"),
    ("5xx for over a minute, others answered", 15, 500, "stderr"),
    ("refused in an outage", 0, 403, "stderr"),
    ("5xx after a refusal", 0, 500, "stderr"),
    ("answered", 0, 200, ""),
    (
        "5xx ten minutes after the last, answered between",
        601,
        500,
        "stdout",
    ),
    ("visitor without a session", 0, NO_SESSION, ""),
    (
        "5xx ten minutes after the last, none answered",
        601,
        500,
        "stderr",
    ),
    ("answered again", 0, 200, ""),
    ("first of one every 90 seconds", 601, 500, "stdout"),
    ("answered after the first", 0, 200, ""),
    ("second of one every 90 seconds", 90, 500, "stderr"),
    ("answered after the second", 0, 200, ""),
    ("third of one every 90 seconds", 90, 500, "stderr"),
    ("answered after the third", 0, 200, ""),
    ("first of one an hour", 3600, 500, "stdout"),
    ("answered in the first hour", 0, 200, ""),
    ("second of one an hour", 3600, 500, "stdout"),
    ("answered in the second hour", 0, 200, ""),
    ("third of one an hour", 3600, 500, "stdout"),
    ("answered in the third hour", 0, 200, ""),
    ("timeout", 601, TIMEOUT, "stdout"),
    ("network failure", 0, NETWORK, "stdout"),
    ("answered at last", 0, 200, ""),
];
const SIGN_OUTS: [Step; 4] = [
    ("first 5xx", 601, 500, "stdout"),
    ("refused", 0, 403, "stderr"),
    ("signed out", 0, 200, ""),
    (
        "5xx for over a minute, a sign-out between",
        61,
        500,
        "stderr",
    ),
];
const LOCAL_SIGN_INS: [Step; 1] = [("a code nobody gave", 0, 403, "stdout")];
const KINDS: [(&str, &[Step]); 4] = [
    ("auth", CHECKS),
    ("mcp", CHECKS),
    ("logout", &SIGN_OUTS),
    ("localhost", &LOCAL_SIGN_INS),
];
const READY: &str = "ready";
const ANSWERED: i32 = 7;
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

async fn sign_out(parts: http::request::Parts) -> Response {
    stackure::logout(&parts).await
}

async fn call(kind: &str, answer: u16) -> StatusCode {
    *ANSWER.lock().unwrap() = answer;
    let route = || Router::new().route("/", any(|| async {}));
    let app = match kind {
        "mcp" => route().layer(stackure::mcp()),
        "logout" => Router::new().route("/", any(sign_out)),
        _ => route().layer(stackure::auth()),
    };
    let request = Request::builder().uri("/");
    let request = if kind == "localhost" {
        request
            .header("host", "localhost:3000")
            .header("cookie", format!("stackure_code={}", "a".repeat(64)))
    } else {
        request
            .method(if kind == "logout" { "POST" } else { "GET" })
            .header("host", "app.example.com")
            .header("x-forwarded-proto", "https")
            .header("sec-fetch-site", "same-origin")
            .header(
                "cookie",
                if answer == NO_SESSION {
                    String::new()
                } else {
                    format!("__Host-stackure_session={TOKEN}")
                },
            )
    };
    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

async fn take_each_step() {
    for (kind, steps) in KINDS {
        for &(name, seconds, answer, _) in steps {
            if kind == "mcp" && answer == NO_SESSION {
                continue;
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(seconds)).await;
            tokio::time::resume();
            println!("\n== {kind}, {name}");
            eprintln!("\n== {kind}, {name}");
            call(kind, answer).await;
        }
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn child(test: &str) -> Command {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, "1")
        .env("STACKURE_APP_ID", TOKEN)
        .env("STACKURE_APP_SECRET", "secret");
    child
}

fn failed_lines(output: &[u8], step: &str) -> usize {
    String::from_utf8_lossy(output)
        .lines()
        .skip_while(|line| *line != format!("== {step}"))
        .skip(1)
        .take_while(|line| !line.starts_with("== "))
        .filter(|line| line.starts_with(FAILED))
        .count()
}

#[test]
fn failed_call_is_on_stderr_only_when_it_is_refused_or_lasts() {
    if std::env::var(CHILD).is_ok() {
        unsafe { std::env::set_var("STACKURE_BASE_URL", stub()) };
        return block_on(take_each_step());
    }
    let output = child("failed_call_is_on_stderr_only_when_it_is_refused_or_lasts")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    for (kind, steps) in KINDS {
        for &(name, _, answer, stream) in steps {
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
fn request_is_answered_when_no_log_can_be_written() {
    if std::env::var(CHILD).is_ok() {
        unsafe { std::env::set_var("STACKURE_BASE_URL", stub()) };
        println!("{READY}");
        std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
        let answered = block_on(async {
            call("auth", 500).await == StatusCode::INTERNAL_SERVER_ERROR
                && call("auth", 403).await == StatusCode::INTERNAL_SERVER_ERROR
                && call("logout", 403).await == StatusCode::SEE_OTHER
                && call("localhost", 403).await == StatusCode::UNAUTHORIZED
        });
        std::process::exit(if answered { ANSWERED } else { 1 });
    }
    let mut child = child("request_is_answered_when_no_log_can_be_written")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    assert!(stdout.lines().any(|line| line.unwrap().ends_with(READY)));
    drop(child.stderr.take());
    drop(child.stdin.take());
    assert_eq!(child.wait().unwrap().code(), Some(ANSWERED));
}

#[test]
fn unset_app_id_is_on_stderr_at_once() {
    if std::env::var(CHILD).is_ok() {
        let (parts, ()) = Request::new(()).into_parts();
        block_on(stackure::verify(&parts));
        return;
    }
    let output = child("unset_app_id_is_on_stderr_at_once")
        .env_remove("STACKURE_APP_ID")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains(FAILED));
}
