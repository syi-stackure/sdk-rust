use axum::{Router, body::Body, routing::get};
use http::{Request, StatusCode, header::LOCATION, request::Parts};
use std::sync::Once;
use tower::ServiceExt;

const BASE_URL: &str = "https://eu.stackure.com";
const APP_ID: &str = "22222222-2222-4222-8222-222222222222";
const PAGE: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

static ENV: Once = Once::new();

fn sign_in_url() -> String {
    ENV.call_once(|| unsafe {
        std::env::set_var("STACKURE_BASE_URL", BASE_URL);
        std::env::set_var("STACKURE_APP_ID", APP_ID);
        std::env::set_var("STACKURE_APP_SECRET", "secret");
    });
    format!("{BASE_URL}/sign-in/magic-link?app_id={APP_ID}")
}

fn request() -> Request<Body> {
    Request::builder()
        .uri("/")
        .header("host", "app.example.com")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "203.0.113.7")
        .header("accept", PAGE)
        .body(Body::empty())
        .unwrap()
}

fn parts() -> Parts {
    request().into_parts().0
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

async fn never_reached() -> &'static str {
    panic!("auth() let a request with no session through")
}

#[test]
fn page_visit_with_no_session_redirects_to_sign_in() {
    let url = sign_in_url();
    let app = Router::new()
        .route("/", get(never_reached))
        .layer(stackure::auth());
    let response = block_on(app.oneshot(request())).unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers().get(LOCATION).unwrap(), url.as_str());
}

#[test]
fn verify_answers_401_with_sign_in_url_when_no_session() {
    let url = sign_in_url();
    let result = block_on(stackure::verify(&parts()));
    assert!(!result.authenticated);
    let error = result
        .error
        .expect("an unauthenticated result carries an error");
    assert_eq!(error.code, 401);
    assert_eq!(error.sign_in_url, url);
}

#[test]
fn validate_session_answers_signed_out_when_no_session() {
    let url = sign_in_url();
    let session = block_on(stackure::validate_session(&parts())).unwrap();
    assert!(!session.authenticated);
    assert_eq!(session.sign_in_url, url);
}
