# Stackure Rust SDK

[![crates.io](https://img.shields.io/crates/v/stackure.svg)](https://crates.io/crates/stackure)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[Stackure](https://stackure.com) is sign-in and app access for your people and your partners. This SDK adds it to axum, tonic and hyper services as tower middleware.

## Install

```toml
[dependencies]
stackure = "1"
axum = "0.8"
tokio = { version = "1", features = ["full"] }
```

Needs Rust 1.85 or later.

## Quickstart

Set `STACKURE_APP_ID` and `STACKURE_APP_SECRET` from the app's page in Stackure and `STACKURE_BASE_URL` to your region's address, `https://eu.stackure.com` or `https://us.stackure.com`, then add the layer:

```rust
use axum::{Extension, Router, routing::get};
use stackure::User;

async fn home(Extension(user): Extension<User>) -> String {
    format!("Signed in as {}", user.user_email)
}

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/", get(home))
        .layer(stackure::auth());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

An app that ends TLS itself must set `X-Forwarded-Proto: https` on each request.

## Logs

A sign-in check that can't reach Stackure is logged at info, and at error once such failures go on for over 60 seconds. They're over once a check is answered and none has failed for over 10 minutes. A process that lives for one request never reaches 60 seconds, so there an outage shows at your host, not in the SDK's log.

## Docs

- Guide and reference: [stackure.com/docs/rust](https://stackure.com/docs/rust)
- For AI agents: [stackure.com/llms.txt](https://stackure.com/llms.txt)

## Model

Modeled in Mappstack as the Stackure project. Every change starts in the model, then the code follows it.

## License

MIT
