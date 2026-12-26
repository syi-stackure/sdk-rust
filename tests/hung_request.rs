use http::Request;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const SESSION: &str = r#"{"authenticated":false}"#;

type Answer = fn(connection: usize, request: usize) -> &'static str;

static ANSWER: Mutex<Answer> = Mutex::new(|_, _| "");
static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
static WARMED: AtomicUsize = AtomicUsize::new(0);

fn set_answer(answer: Answer) {
    *ANSWER.lock().unwrap() = answer;
    REQUESTS.store(0, Ordering::SeqCst);
}

fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let connection = CONNECTIONS.fetch_add(1, Ordering::SeqCst) + 1;
            std::thread::spawn(move || {
                while stream.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {
                    let request = REQUESTS.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = ANSWER.lock().unwrap()(connection, request);
                    if !body.is_empty() {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            SESSION.len()
                        );
                    }
                }
            });
        }
    });
    port
}

async fn check_session() -> Result<(), String> {
    let (parts, ()) = Request::builder()
        .header("cookie", format!("stackure_session={TOKEN}"))
        .body(())
        .unwrap()
        .into_parts();
    let start = Instant::now();
    let result = stackure::validate_session(&parts).await;
    assert!(start.elapsed() < Duration::from_millis(2300));
    result.map(|_| ()).map_err(|e| e.code().to_owned())
}

#[test]
fn hung_first_try_is_answered_by_the_second() {
    let port = serve();
    unsafe {
        std::env::set_var("STACKURE_BASE_URL", format!("http://127.0.0.1:{port}"));
        std::env::set_var("STACKURE_APP_ID", TOKEN);
        std::env::set_var("STACKURE_APP_SECRET", "secret");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        set_answer(|_, request| if request > 1 { SESSION } else { "" });
        assert_eq!(check_session().await, Ok(()));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 2);

        set_answer(|_, request| if request > 1 { SESSION } else { "{" });
        assert_eq!(check_session().await, Ok(()));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 2);

        set_answer(|_, _| SESSION);
        let (a, b, c) = tokio::join!(check_session(), check_session(), check_session());
        assert_eq!((a, b, c), (Ok(()), Ok(()), Ok(())));
        WARMED.store(CONNECTIONS.load(Ordering::SeqCst), Ordering::SeqCst);
        set_answer(|connection, _| {
            if connection > WARMED.load(Ordering::SeqCst) {
                SESSION
            } else {
                ""
            }
        });
        for _ in 0..3 {
            assert_eq!(check_session().await, Ok(()));
        }
        assert!(REQUESTS.load(Ordering::SeqCst) > 3);

        set_answer(|_, _| "");
        assert_eq!(check_session().await, Err("timeout".into()));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 2);

        set_answer(|_, _| "");
        let sent = stackure::send_magic_link("user@example.com").await;
        assert_eq!(sent.map_err(|e| e.code()).err(), Some("timeout"));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 1);
    });
}
