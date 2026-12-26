use http::Request;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const SESSION: &str = r#"{"authenticated":false,"message":"sent"}"#;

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

async fn send_link() -> Result<(), &'static str> {
    let sent = stackure::send_magic_link("user@example.com").await;
    sent.map(|_| ()).map_err(|e| e.code())
}

async fn silence_pooled_connections() {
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
}

async fn next_calls_are_answered_at_once() {
    let start = Instant::now();
    assert_eq!(check_session().await, Ok(()));
    assert_eq!(send_link().await, Ok(()));
    assert!(start.elapsed() < Duration::from_millis(500));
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

        silence_pooled_connections().await;
        assert_eq!(check_session().await, Ok(()));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 2);
        next_calls_are_answered_at_once().await;

        silence_pooled_connections().await;
        assert_eq!(send_link().await, Err("timeout"));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 1);
        next_calls_are_answered_at_once().await;

        set_answer(|_, _| "");
        assert_eq!(check_session().await, Err("timeout".into()));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 2);

        set_answer(|_, _| "");
        assert_eq!(send_link().await, Err("timeout"));
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 1);
    });
}
