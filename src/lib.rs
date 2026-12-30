//! Stackure is the Rust SDK for the Stackure authentication API.
//!
//! Stackure provides sign-in and app access for your people and your
//! partners. This SDK wraps the public API behind 11 free functions and a
//! tower middleware.
//!
//! # Quickstart
//!
//! Protect an axum app:
//!
//! ```no_run
//! # use axum::{Router, routing::get};
//! # let app: Router = Router::new().route("/", get(|| async {}));
//! let app = app.layer(stackure::auth());
//! ```
//!
//! The layer works in any tower stack: axum, tonic or hyper.
//!
//! Access the authenticated user inside a handler:
//!
//! ```no_run
//! # fn example(parts: &http::request::Parts) {
//! let user = stackure::user_from_request(parts);
//! # }
//! ```
//!
//! Manual verification without middleware:
//!
//! ```no_run
//! # async fn example(parts: &http::request::Parts) {
//! let result = stackure::verify(parts).await;
//! if result.authenticated {
//!     // use result.user
//! }
//! # }
//! ```
//!
//! Send a magic-link email:
//!
//! ```no_run
//! # async fn example() {
//! let response = stackure::send_magic_link("user@example.com").await;
//! # }
//! ```
//!
//! Sign the user out, ending their access everywhere. Mount it for every method
//! on the sign-out path. Trigger it with a form or button that POSTs from the
//! app's own page; a link or any other request is sent to Stackure's sign-out
//! page, where the user confirms. Awaiting it yields the redirect response,
//! never an error:
//!
//! ```no_run
//! # use axum::{Router, routing::any};
//! async fn logout(parts: http::request::Parts) -> axum::response::Response {
//!     stackure::logout(&parts).await
//! }
//!
//! let app: Router = Router::new().route("/logout", any(logout));
//! ```
//!
//! # Sign-in handoff
//!
//! Stackure's session cookie is scoped to the Stackure host and is never
//! visible to your app. After a successful magic-link sign-in, Stackure hands
//! the browser back to the app's registered URL with a `session_token` POST
//! form field: an app-scoped session token valid only for this app, accepted
//! by the validate endpoint for your app ID and never by Stackure itself.
//!
//! The [`auth`] layer consumes it automatically: it validates the token, stores
//! it in a `stackure_session` cookie on your own domain, named
//! `__Host-stackure_session` over https, and redirects to the same URL as a GET.
//! The request counts as https by its URI scheme or `X-Forwarded-Proto`, as tower
//! says nothing of the connection: an app that ends TLS itself sets that header.
//! Invalid tokens are ignored. A handoff body whose stated length is over 4 KB is
//! passed to your app untouched; one that states no length and runs over 4 KB
//! gets a 413.
//!
//! # Session binding
//!
//! Sessions are not bound to the browser's user agent or IP address. On every
//! call it makes for a request, the SDK still forwards the browser's
//! `User-Agent` and sends its IP address in `Stackure-Client-IP`: the first
//! `X-Forwarded-For` entry, else the peer address. They are informational
//! only; validation does not depend on them.
//!
//! Every request with a session token is validated against Stackure, so revoking
//! a session takes effect immediately. Requests without a well-formed token get
//! the sign-in URL without a Stackure call, except under `auth()` on localhost,
//! where the sign-in URL comes from Stackure.
//!
//! # Content negotiation
//!
//! The [`auth`] layer inspects the `Accept` header. Browser requests (`Accept:
//! text/html`) redirect to the sign-in URL on 401. API requests (`Accept:
//! application/json`) receive a JSON error body.
//!
//! # MCP
//!
//! Protect an MCP route:
//!
//! ```no_run
//! # use axum::{Router, routing::any};
//! # let app: Router = Router::new().route("/mcp", any(|| async {}));
//! let app = app.layer(stackure::mcp());
//! ```
//!
//! AI clients such as Claude, Claude Code, VS Code and Cursor sign users in
//! through Stackure. This one line checks every MCP request in real time with
//! the same app secret; there is no extra setup. The MCP endpoint must be
//! served from the same site as the app's registered URL unless an MCP URL is
//! set for the app in Stackure.
//!
//! The [`mcp`] layer reads only `Authorization: Bearer` and ignores cookies.
//! It attaches the user exactly as [`auth`] does, and otherwise answers in
//! JSON, never with a redirect or a cookie: 401 with a `WWW-Authenticate`
//! header when not signed in, 503 when the check itself fails.
//!
//! # Identity facts
//!
//! Every authenticated [`User`], from [`auth`] or [`mcp`], also carries 2
//! facts from the user's Stackure organization: `user_is_app_admin` is true
//! when the user is an app admin or owner there, in charge of its apps, and
//! `user_teams` lists the Stackure teams they belong to (empty when none).
//! Stackure defines no in-app permissions; the app decides what these mean.
//!
//! List the users in the caller's organization who can open the app, and the
//! teams that have it, for pickers and sharing. Each call returns one page,
//! sorted by name:
//!
//! ```no_run
//! # async fn example(parts: &http::request::Parts) -> Result<(), stackure::StackureError> {
//! let opts = stackure::DirectoryOptions {
//!     query: Some("ada".into()),
//!     ..Default::default()
//! };
//! let page = stackure::directory_users(parts, &opts).await?;
//! // page.items, page.next_cursor, page.total
//! let teams = stackure::directory_teams(parts, &Default::default()).await?;
//! # Ok(())
//! # }
//! ```
//!
//! `query` matches a user's name, email and job title, or a team's name.
//! `limit` is the page size: 100 by default, 200 at most. Pass `next_cursor`
//! as `cursor` to get the next page; it's `None` on the last one. `total` is
//! set on the first page when there are 10,000 matches or fewer. `ids` returns
//! only those IDs that can open the app, up to 200, to check or name people
//! and teams you already store.
//!
//! [`directory_users`] and [`directory_teams`] are authenticated by the
//! request's session cookie, so call them from a route behind [`auth`]; MCP
//! bearer tokens are not accepted. A request without a valid session gets
//! [`StackureError::Auth`].
//!
//! # Closed organizations
//!
//! When an organization closes in Stackure, every app it used that another
//! organization added is asked to delete what it stores for it and for the
//! organizations under it. Register one function to do that:
//!
//! ```no_run
//! # async fn delete_org(account_id: &str) -> Result<(), std::io::Error> { Ok(()) }
//! stackure::on_org_closed(|account_id| async move { delete_org(&account_id).await });
//! ```
//!
//! `account_id` is the closed organization's ID, the same value as
//! [`User::account_id`]. There is no scheduled job, endpoint or setting to
//! add. Stackure tells the app at once with a signed POST to its registered
//! URL, or its MCP URL, that says only that closures wait. The [`auth`] and
//! [`mcp`] layers check the signature and answer it before your code and
//! before any session check. The SDK also checks once when [`on_org_closed`]
//! is called inside a tokio runtime, and Stackure reports waiting closures on
//! the session checks the SDK already makes. The SDK then runs the function
//! once for each closed organization and tells Stackure each one is done when
//! the function returns `Ok`.
//!
//! The route at that URL must take a POST, as the sign-in handoff needs too:
//! add the layer with `Router::layer`. Add it after, so outside, any layer that
//! turns away a POST from another site, such as a CSRF check. Let a POST with
//! a `Stackure-Signature` header through a firewall or bot filter in front of
//! the app. If one can't get through, Stackure tries again for about 7 days,
//! and the next session check still delivers.
//!
//! The function must be safe to repeat and to overlap: the same organization
//! can arrive again, for example when the app stops between deleting and
//! telling Stackure, and 2 copies of the app can delete it at the same time. It
//! must also succeed when there is nothing left to delete. When it returns an
//! error or panics, the SDK prints it to standard error, goes on to the next
//! organization, and tries that one again when Stackure next tells it or on a
//! later check, at least 5 minutes later. When it still runs after 5 minutes,
//! the SDK prints that, goes on to the next organization, and tells Stackure
//! when it ends. Stackure keeps each one waiting for 1 year.
//!
//! Stackure's POST is answered when the deletes are done. Stackure waits 1
//! minute for the answer, and a delete carries on after that for as long as the
//! process runs. Some hosts, such as serverless ones, stop a process once it has
//! answered or its caller has hung up, or end a request sooner. There, hand a
//! delete that can take longer to the host's own background job, or do it in
//! steps that are safe to repeat and return an error until all are done.
//!
//! Until [`on_org_closed`] is registered, the SDK prints once to standard
//! error that closed organizations are waiting, and the app's page in
//! Stackure shows how many. Only the app secret receives closed
//! organizations; the development secret never does.
//!
//! # Configuration
//!
//! The SDK reads `STACKURE_APP_ID`, `STACKURE_APP_SECRET` and
//! `STACKURE_BASE_URL` once, on its first call, and keeps them until the
//! process exits. Restart the app after changing them.
//!
//! `STACKURE_APP_ID` must be set to the app's UUID, shown on the app page in
//! Stackure, and `STACKURE_APP_SECRET` to the app secret shown when the app
//! was registered (or last rotated) in Stackure. The secret is sent as the
//! `X-App-Secret` header on every call. Every call that needs either fails
//! with [`StackureError::Validation`] when it is unset, or when
//! `STACKURE_APP_ID` is not a UUID. The sign-out made by [`logout`] needs
//! neither: it carries the user's session token and sends the secret only when
//! it is set.
//!
//! `STACKURE_BASE_URL` must be set to your region's address,
//! `https://eu.stackure.com` or `https://us.stackure.com`. Every call goes
//! there, and every call fails with [`StackureError::Validation`] when it is
//! unset, isn't an `https` URL or has a query or fragment. `http` is accepted
//! only on `localhost` or `127.0.0.1`. A trailing `/` is dropped.
//!
//! People can open a newly registered app once an app admin gives it to
//! everyone in the organization or to one of their teams in Stackure. App
//! admins and the owner can always open it, so they can test sign-in first.
//!
//! Every SDK call has one 2-second wall-clock deadline covering connect,
//! headers, body and any retry. Only reads are retried, once and on a new
//! connection: a session check or directory call with no full answer in half
//! of that time is tried again at once for the time left, and one that gets a
//! 5xx response or a connection failure is tried again after 500 ms, if more
//! than 500 ms of the deadline remain. Calls that change something are never
//! retried: sending a magic link, the localhost sign-in code swap, sign-out
//! and the closed organizations check. A call still unanswered at the
//! deadline, even while reading the body, surfaces as
//! [`StackureError::Timeout`].
//!
//! # Errors
//!
//! Every function except [`verify`] and [`logout`] returns [`StackureError`].
//! [`logout`] never returns an error: a failed sign-out call still ends in a
//! redirect. Match on the variant, or call [`StackureError::code`] for the same
//! lowercase category string the other Stackure SDKs expose as `.code` and
//! [`StackureError::status_code`] for the HTTP status.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod client;
mod config;
mod errors;
mod events;
mod middleware;
mod types;
mod validation;

pub use client::{directory_teams, directory_users, send_magic_link};
pub use errors::StackureError;
pub use events::on_org_closed;
pub use middleware::{
    Auth, AuthLayer, auth, logout, mcp, user_from_request, validate_session, verify,
};
pub use types::{
    DirectoryOptions, DirectoryPage, DirectoryUser, MagicLinkResponse, Session, Team, User,
    VerifyError, VerifyResult,
};
