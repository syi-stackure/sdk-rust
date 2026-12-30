//! Deleting what the app stores for closed organizations.

use std::collections::BTreeSet;
use std::fmt::{Display, Write};
use std::future::Future;
use std::io::Write as _;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use http::StatusCode;
use ring::digest::{SHA256, digest};
use ring::hmac;
use tokio::sync::Mutex;

use crate::client::take_events;
use crate::config::{DELETE_WAIT, MAX_EVENTS, MAX_KNOCK_AGE, app_id, app_secret};

type Deletion = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
type OrgClosed = Arc<dyn Fn(String) -> Deletion + Send + Sync>;

static ORG_CLOSED: RwLock<Option<OrgClosed>> = RwLock::new(None);
static DRAINING: Mutex<()> = Mutex::const_new(());
static DELETING: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());
static UNHANDLED: AtomicBool = AtomicBool::new(false);

/// Register the function that deletes what the app stores for a closed
/// organization and for the organizations under it.
///
/// It's called with the closed organization's ID, the same value as
/// [`User::account_id`](crate::User::account_id), once for each closed
/// organization, as soon as Stackure tells the app through
/// [`auth`](crate::auth) or [`mcp`](crate::mcp). Stackure is told each one is
/// done when it returns `Ok`. When it returns an error or panics, the SDK
/// prints it to standard error, goes on to the next organization, and tries
/// that one again when Stackure next tells it or on a later session check, at
/// least 5 minutes later. It must be safe to repeat and to overlap, and also
/// succeed when there is nothing left to delete.
///
/// Registering replaces any earlier function. Called inside a tokio runtime,
/// it also checks for closed organizations right away; otherwise the next
/// session check does.
///
/// # Example
///
/// ```no_run
/// # async fn delete_org(account_id: &str) -> Result<(), std::io::Error> { Ok(()) }
/// stackure::on_org_closed(|account_id| async move { delete_org(&account_id).await });
/// ```
pub fn on_org_closed<F, Fut, E>(f: F)
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: Display,
{
    let f: OrgClosed = Arc::new(move |account_id| -> Deletion {
        let deleting = f(account_id);
        Box::pin(async move { deleting.await.map_err(|e| e.to_string()) })
    });
    *ORG_CLOSED.write().unwrap_or_else(PoisonError::into_inner) = Some(f);
    drain_events();
}

fn org_closed() -> Option<OrgClosed> {
    ORG_CLOSED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Act on the `events_waiting` count from a session check.
pub(crate) fn note_events(waiting: u64) {
    if waiting > 0 && handler().is_some() {
        drain_events();
    }
}

/// The registered function, or `None` after saying once that there is none.
fn handler() -> Option<OrgClosed> {
    let f = org_closed();
    if f.is_none() && !UNHANDLED.swap(true, Ordering::Relaxed) {
        let _ = writeln!(
            std::io::stderr(),
            "stackure: closed organizations are waiting for this app to delete their data. Register stackure::on_org_closed to delete it."
        );
    }
    f
}

fn drain_events() {
    let (Some(f), Ok(rt)) = (org_closed(), tokio::runtime::Handle::try_current()) else {
        return;
    };
    let Ok(draining) = DRAINING.try_lock() else {
        return;
    };
    rt.spawn(async move {
        let _draining = draining;
        drain(&f).await
    });
}

async fn drain(f: &OrgClosed) -> bool {
    process_events(f).await.unwrap_or_else(|e| not_deleted(&e))
}

fn not_deleted(e: &str) -> bool {
    let _ = writeln!(
        std::io::stderr(),
        "stackure: closed organizations not deleted yet: {e}"
    );
    false
}

/// The status that answers a knock, Stackure saying that events wait. A
/// drain already running may have missed them, so it runs another, unless the
/// sender hangs up first, which drops this future. Once started, the drain
/// has its own task and carries on without the sender.
pub(crate) async fn knock_status(signature: &str) -> StatusCode {
    if !signed_now(signature) {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(f) = handler() else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let draining = DRAINING.lock().await;
    let drained = tokio::spawn(async move {
        let _draining = draining;
        drain(&f).await
    });
    if drained.await.unwrap_or_default() {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn signed_now(signature: &str) -> bool {
    let mut parts = signature.split(',');
    let at = parts.next().and_then(|t| t.strip_prefix("t="));
    let (Some(at), Ok(id), Ok(secret)) = (at, app_id(), app_secret()) else {
        return false;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if at
        .parse::<u64>()
        .map_or(true, |at| now.abs_diff(at) > MAX_KNOCK_AGE)
    {
        return false;
    }
    let key = hex(digest(&SHA256, secret.as_bytes()).as_ref());
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
    let signed = format!("{at}.{id}");
    parts
        .filter_map(|p| unhex(p.strip_prefix("v1=")?))
        .any(|tag| hmac::verify(&key, signed.as_bytes(), &tag).is_ok())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Whether all that waited is deleted. One organization that fails or never
/// ends keeps no other waiting: the rest are deleted and acknowledged.
async fn process_events(f: &OrgClosed) -> Result<bool, String> {
    let (mut ack, mut done) = (Vec::new(), true);
    loop {
        let res = take_events(&ack, MAX_EVENTS)
            .await
            .map_err(|e| e.to_string())?;
        ack.clear();
        let mut page = true;
        for e in res.events {
            if e.kind != "org.closed" {
                continue;
            }
            match delete_org(f, &e.id, e.data.account_id).await {
                Ok(()) => ack.push(e.id),
                Err(e) => page = not_deleted(&e),
            }
        }
        done &= page;
        if res.more && (page || !ack.is_empty()) {
            continue;
        }
        if !ack.is_empty() {
            take_events(&ack, 0).await.map_err(|e| e.to_string())?;
        }
        return Ok(done);
    }
}

/// An organization whose delete runs in this process, until dropped.
struct Deleting(String);

impl Deleting {
    fn start(account_id: &str) -> Option<Self> {
        let mut deleting = DELETING.lock().unwrap_or_else(PoisonError::into_inner);
        let id = account_id.to_string();
        deleting.insert(id.clone()).then_some(id).map(Self)
    }
}

impl Drop for Deleting {
    fn drop(&mut self) {
        let mut deleting = DELETING.lock().unwrap_or_else(PoisonError::into_inner);
        deleting.remove(&self.0);
    }
}

/// A delete still running after `DELETE_WAIT` is left to finish on its own,
/// and to be acknowledged then. Meanwhile it isn't started again.
async fn delete_org(f: &OrgClosed, event_id: &str, account_id: String) -> Result<(), String> {
    let Some(deleting) = Deleting::start(&account_id) else {
        return Err(format!("deleting organization {account_id} still runs"));
    };
    let mut ended = Box::pin(run_org_closed(Arc::clone(f), account_id.clone(), deleting));
    if let Ok(result) = tokio::time::timeout(DELETE_WAIT, &mut ended).await {
        return result;
    }
    let event_id = event_id.to_string();
    tokio::spawn(async move {
        let mut result = ended.await;
        if result.is_ok() {
            let acked = take_events(&[event_id], 0).await;
            result = acked.map(drop).map_err(|e| e.to_string());
        }
        if let Err(e) = result {
            not_deleted(&e);
        }
    });
    Err(format!(
        "deleting organization {account_id} still runs after {} minutes",
        DELETE_WAIT.as_secs() / 60
    ))
}

async fn run_org_closed(
    f: OrgClosed,
    account_id: String,
    deleting: Deleting,
) -> Result<(), String> {
    let id = account_id.clone();
    let run = async move {
        let _deleting = deleting;
        f(id).await
    };
    match tokio::spawn(run).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("deleting organization {account_id}: {e}")),
        Err(e) if e.is_panic() => {
            let p = e.into_panic();
            let msg = p
                .downcast_ref::<&str>()
                .map(|m| (*m).to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            Err(format!(
                "deleting organization {account_id} panicked: {msg}"
            ))
        }
        Err(e) => Err(format!("deleting organization {account_id}: {e}")),
    }
}
