#![cfg(feature = "axum")]

use axum::response::IntoResponse;
use axum::{Router, body::Body, extract::State, middleware, routing::any};
use http::{HeaderMap, Request, StatusCode};
use ring::{digest, hmac};
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const ID: &str = "abcdef11-1111-4111-8111-111111111111";

/// What Stackure holds for the app until it is acknowledged, and the calls made.
#[derive(Clone, Default)]
struct Stackure(Arc<Mutex<(Vec<String>, u32)>>);

impl Stackure {
    fn queue(&self, orgs: &[&str]) {
        self.0.lock().unwrap().0 = orgs.iter().map(ToString::to_string).collect();
    }
    fn left(&self) -> Vec<String> {
        self.0.lock().unwrap().0.clone()
    }
    fn calls(&self) -> u32 {
        self.0.lock().unwrap().1
    }
}

async fn events(State(s): State<Stackure>, body: String) -> String {
    let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mut s = s.0.lock().unwrap();
    s.1 += 1;
    let acked = |org: &String| {
        sent["ack"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == org))
    };
    s.0.retain(|org| !acked(org));
    let take = if sent["max_events"] == 0 {
        &[]
    } else {
        &s.0[..]
    };
    let events: Vec<_> = take
        .iter()
        .map(|o| serde_json::json!({"id": o, "type": "org.closed", "data": {"account_id": o}}))
        .collect();
    serde_json::json!({ "events": events }).to_string()
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn sign(secret: &str, at: u64) -> String {
    sign_for(ID, secret, at)
}

fn sign_for(app: &str, secret: &str, at: u64) -> String {
    let key = hex(digest::digest(&digest::SHA256, secret.as_bytes()));
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    hex(hmac::sign(&key, format!("{at}.{app}").as_bytes()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn knock_at(at: u64, secrets: &[&str]) -> String {
    let mut parts = vec![format!("t={at}")];
    parts.extend(secrets.iter().map(|s| format!("v1={}", sign(s, at))));
    parts.join(",")
}

fn knock(secrets: &[&str]) -> String {
    knock_at(now(), secrets)
}

/// Turns away what does not come from the app's own page.
async fn csrf(
    headers: HeaderMap,
    request: Request<Body>,
    next: middleware::Next,
) -> axum::response::Response {
    if headers.contains_key("x-csrf-token") {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

async fn send(layer: stackure::AuthLayer, signature: &str) -> u16 {
    let app = Router::new()
        .route("/", any(|| async { StatusCode::IM_A_TEAPOT }))
        .layer(middleware::from_fn(csrf))
        .layer(layer);
    let request = Request::post("/")
        .header("host", "app.example.com")
        .header("stackure-signature", signature)
        .body(Body::empty())
        .unwrap();
    app.oneshot(request).await.unwrap().status().as_u16()
}

async fn send_owned(signature: String) -> u16 {
    send(stackure::auth(), &signature).await
}

#[test]
fn signature_matches_stackures() {
    // The platform's test holds the same value
    assert_eq!(
        sign_for(
            "11111111-1111-4111-8111-111111111111",
            "secret",
            1_767_225_600
        ),
        "2c2fed32b8ea9694f1d558733eb48c771ea9f6eea37e12910db2188118ae3c3c"
    );
}

#[tokio::test]
async fn knocks_are_checked_then_delete_before_they_are_answered() {
    let stackure = Stackure::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    unsafe {
        std::env::set_var(
            "STACKURE_BASE_URL",
            format!("http://{}", listener.local_addr().unwrap()),
        );
        // Stackure signs its own lowercase form
        std::env::set_var("STACKURE_APP_ID", ID.to_uppercase());
        std::env::set_var("STACKURE_APP_SECRET", "secret");
    }
    let api = Router::new()
        .fallback(events)
        .with_state(stackure.clone())
        .into_make_service();
    tokio::spawn(async move { axum::serve(listener, api).await });

    let good = knock(&["secret"]);
    for layer in [stackure::auth(), stackure::mcp()] {
        for bad in [
            knock(&["wrong"]),
            knock(&[]),
            "x".into(),
            "t=,v1=".into(),
            format!("{good}0"),
            format!("t=1{}", &good[2..]),
            good.replace("v1=", "v0="),
            knock_at(now() - 360, &["secret"]),
            knock_at(now() + 360, &["secret"]),
        ] {
            assert_eq!(send(layer.clone(), &bad).await, 401, "{bad}");
        }
        assert_eq!(send(layer, &good).await, 503, "no delete function");
    }
    assert_eq!(stackure.calls(), 0, "a bad signature must cost no call");

    for layer in [stackure::auth(), stackure::mcp()] {
        stackure.queue(&[]);
        let fails = Arc::new(AtomicBool::new(true));
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let (failing, deleting) = (fails.clone(), deleted.clone());
        stackure::on_org_closed(move |id| {
            let bad = id == "bad" && failing.load(Ordering::Relaxed);
            deleting.lock().unwrap().push(id);
            async move { if bad { Err("not deleted") } else { Ok(()) } }
        });
        send(layer.clone(), &good).await;

        stackure.queue(&["bad", "good", "last"]);
        assert_eq!(send(layer.clone(), &good).await, 503);
        assert_eq!(stackure.left(), ["bad"]);
        fails.store(false, Ordering::Relaxed);
        assert_eq!(send(layer.clone(), &knock(&["next", "secret"])).await, 204);
        assert_eq!(send(layer, &good).await, 204);
        assert_eq!(*deleted.lock().unwrap(), ["bad", "good", "last", "bad"]);
        assert_eq!(stackure.left().len(), 0);
    }

    slow_deletes_hold_up_no_other(&stackure, good).await;
}

async fn slow_deletes_hold_up_no_other(stackure: &Stackure, good: String) {
    // The answer waits for a slow delete, which outlives a sender that hangs up
    let (finish, finished) = tokio::sync::watch::channel(false);
    let (deleting, mut deleted) = tokio::sync::mpsc::unbounded_channel();
    stackure::on_org_closed(move |id| {
        let mut finished = finished.clone();
        let waits = id == "slow" || id == "never";
        deleting.send(id).unwrap();
        async move {
            if waits {
                let _ = finished.wait_for(|done| *done).await;
            }
            Ok::<(), String>(())
        }
    });
    send(stackure::auth(), &good).await;
    stackure.queue(&["slow"]);
    let short = Duration::from_millis(50);
    let cut = tokio::time::timeout(short, send(stackure::auth(), &good));
    assert!(cut.await.is_err());
    let cut = tokio::time::timeout(short, send(stackure::auth(), &good));
    assert!(cut.await.is_err());
    assert_eq!(stackure.left(), ["slow"]);

    // Senders that hang up leave nothing waiting: no drain runs for them
    let before = stackure.calls();
    for _ in 0..20 {
        let waiting = tokio::spawn(send_owned(good.clone()));
        tokio::task::yield_now().await;
        waiting.abort();
        assert!(waiting.await.is_err());
    }
    finish.send(true).unwrap();
    // A knock during a drain runs another after it
    assert_eq!(send(stackure::auth(), &good).await, 204);
    assert_eq!(stackure.left().len(), 0);
    assert_eq!(stackure.calls(), before + 2, "one ack and one drain");
    assert_eq!(deleted.recv().await.unwrap(), "slow");

    // A delete that never returns holds up no other and is not started again
    finish.send(false).unwrap();
    stackure.queue(&["never", "good"]);
    let answered = tokio::spawn(send_owned(good.clone()));
    assert_eq!(deleted.recv().await.unwrap(), "never");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::resume();
    assert_eq!(answered.await.unwrap(), 503);
    assert_eq!(stackure.left(), ["never"]);
    assert_eq!(deleted.recv().await.unwrap(), "good");
    assert_eq!(send(stackure::auth(), &good).await, 503);
    assert!(deleted.try_recv().is_err(), "started again beside itself");
    finish.send(true).unwrap();
    while !stackure.left().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
