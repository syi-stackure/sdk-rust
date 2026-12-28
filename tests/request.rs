use http::Request;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};

const TOKEN: &str = "11111111-1111-4111-8111-111111111111";
const SESSION: &str = r#"{"authenticated":false}"#;

fn set_env(base_url: &str, app_id: &str, app_secret: &str) {
    unsafe {
        std::env::set_var("STACKURE_BASE_URL", base_url);
        std::env::set_var("STACKURE_APP_ID", app_id);
        std::env::set_var("STACKURE_APP_SECRET", app_secret);
    }
}

fn sent(listener: &TcpListener, forwarded_for: Option<&str>) -> String {
    let mut request = Request::builder()
        .header("cookie", format!("stackure_session={TOKEN}"))
        .extension(SocketAddr::from(([198, 51, 100, 9], 1234)));
    if let Some(value) = forwarded_for {
        request = request.header("x-forwarded-for", value);
    }
    let (parts, ()) = request.body(()).unwrap().into_parts();
    let listener = listener.try_clone().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            let mut buffer = [0; 4096];
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0, "request ended early");
            head.push_str(std::str::from_utf8(&buffer[..read]).unwrap());
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SESSION}",
            SESSION.len()
        )
        .unwrap();
        sender.send(head).unwrap();
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(stackure::validate_session(&parts))
        .unwrap();
    receiver
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("no request was sent")
}

#[test]
fn request_carries_client_address_and_the_environment_first_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    set_env(&format!("{base_url}/"), TOKEN, "secret");
    assert_eq!(stackure::base_url(), base_url);
    set_env("https://example.com", "changed", "changed");

    let head = sent(&listener, Some("203.0.113.7, 10.0.0.1"));
    assert!(
        head.starts_with(&format!(
            "GET /api/public/auth/session/validate?app_id={TOKEN} "
        )),
        "{head}"
    );
    assert!(head.contains("x-app-secret: secret\r\n"), "{head}");
    assert!(
        head.contains("stackure-client-ip: 203.0.113.7\r\n"),
        "{head}"
    );
    assert!(sent(&listener, None).contains("stackure-client-ip: 198.51.100.9\r\n"));
}
