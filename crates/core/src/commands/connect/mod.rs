//! Connect lifecycle — loads the profile, spawns openvpn, watches the
//! management interface, applies DNS and routes.
//!
//! The daemon supplies a pre-acquired access token for AAD profiles.
//! Certificate profiles pass `None`.
//!
//! Internally the module is split into:
//!
//! - [`auth`] — `RenegCreds` + the auth-user-pass file writer
//! - [`apply`] — DNS + route apply, the only side effects on the kernel
//! - [`validation`] — preflight checks (root-CA hash pinning)
//!
//! This `mod.rs` keeps just the public types and the event-loop
//! orchestration that ties them together.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use azvpn_openvpn::{
    Event, LogLevel, ManagementClient, OpenVpnProcess, PushOptions, Realm, VpnState,
};
use azvpn_profile::VpnProfile;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, instrument};

use crate::dns;
use crate::metrics::{ByteSample, ConnectionMetrics, throughput_between};
use crate::netmon::NetMon;
use crate::route::RouteManager;
use crate::{Error, Result};

mod apply;
mod auth;
mod retry;
mod validation;
mod watchdog;

use auth::{AAD_AUTH_USERNAME, RenegCreds, build_auth_file, rewrite_auth_file};
use retry::AttemptOutcome;
use watchdog::Watchdog;

/// Inputs the CLI / daemon / GUI marshals into a single bag. Stable across
/// the orchestration call so callers can compose options without juggling
/// long signatures.
///
/// `profile` is the parsed struct (caller — CLI or daemon — owns the
/// parse); `profile_label` is a free-form display string echoed back in
/// status output. Carrying the parsed profile instead of a path lets the
/// daemon run with `ProtectHome=yes` even when the user's XML lives in
/// `~/Downloads`.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub profile: Arc<VpnProfile>,
    pub profile_label: String,
    pub openvpn_binary: PathBuf,
    pub verbose: bool,
}

/// Refresh hook for the AAD bearer between retry attempts. The daemon
/// supplies one that silent-refreshes against its
/// [`azvpn_auth::daemon_cache::DaemonTokenCache`]; non-AAD profiles
/// pass `None` for the whole hook. `Ok(None)` from the closure means
/// "skip the refresh, keep the previous token" (e.g. cache file
/// transiently missing) — separates that from a hard `Err`.
///
/// `Pin<Box<dyn Future>>` rather than async-fn-in-trait because
/// async-fn-in-trait doesn't `dyn` cleanly on stable Rust today.
pub type BearerRefresh = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = std::result::Result<Option<String>, String>> + Send>>
        + Send
        + Sync,
>;

/// Latest connection state. Driven by openvpn's mgmt-state events plus
/// the synthetic ones the connect loop emits before / after openvpn
/// itself owns the lifecycle. Observers (e.g. the daemon's `status`
/// handler) use [`tokio::sync::watch`] to read the current value
/// without locking; [`watch::Receiver::wait_for`] gives a natural
/// "wait until Connected" primitive.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConnectionStatus {
    Idle,
    Connecting,
    Configuring,
    Ready {
        local_ip: Option<std::net::IpAddr>,
    },
    Stopping,
    OpenVpn {
        state: VpnState,
        local_ip: Option<std::net::IpAddr>,
    },
    Stopped,
    Failed(String),
}

pub struct ConnectionUpdates {
    pub status: watch::Sender<ConnectionStatus>,
    pub pushed: watch::Sender<Option<PushOptions>>,
    pub metrics: watch::Sender<ConnectionMetrics>,
}

/// Connect entry point. Drives `attempt()` under an exponential backoff
/// — transient failures retry, fatal failures (config bugs, credentials
/// rejected, weak cipher policy) propagate up immediately.
#[instrument(skip_all, name = "connect", fields(profile = %opts.profile_label))]
pub async fn run(
    opts: ConnectOptions,
    initial_token: Option<String>,
    refresh: Option<BearerRefresh>,
    updates: ConnectionUpdates,
    cancel: CancellationToken,
) -> Result<()> {
    // Root-CA check is a pure function of the profile; hoisted out of
    // the retry loop so we don't redo it 8× per failing connect.
    validation::bundled_root_matches(&opts.profile)?;

    let mut backoff = retry::default_backoff();
    let mut attempt_no: u32 = 0;
    let mut access_token = initial_token;
    loop {
        attempt_no += 1;
        info!(attempt = attempt_no, "connect attempt");
        let outcome = attempt(
            &opts,
            access_token.as_deref(),
            refresh.as_ref(),
            &updates,
            cancel.clone(),
        )
        .await;
        match outcome {
            AttemptOutcome::Completed => {
                return Ok(());
            }
            AttemptOutcome::Fatal(e) => {
                tracing::error!(error = %e, "connect attempt hit a fatal error; not retrying");
                return Err(e);
            }
            AttemptOutcome::Transient(e) => {
                if cancel.is_cancelled() {
                    tracing::info!("retry skipped — user cancelled");
                    return Ok(());
                }
                updates.status.send_replace(ConnectionStatus::Connecting);
                let Some(delay) = backoff.next() else {
                    tracing::warn!(
                        attempts = attempt_no,
                        error = %e,
                        "retry budget exhausted; giving up"
                    );
                    return Err(e);
                };
                tracing::warn!(
                    attempt = attempt_no,
                    next_in = ?delay,
                    error = %e,
                    "transient connect failure; retrying"
                );
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = cancel.cancelled() => {
                        return Ok(());
                    }
                }
                // Refresh the bearer before the next attempt — retrying
                // with the AT that just got RST'd post-TLS would just
                // burn the budget. Best-effort: refresh failures fall
                // through to a retry with the prior token.
                if let Some(refresh) = refresh.as_ref() {
                    match tokio::select! { result = refresh() => result, () = cancel.cancelled() => return Ok(()) }
                    {
                        Ok(Some(t)) => {
                            info!(
                                attempt = attempt_no + 1,
                                "refreshed AAD bearer for next attempt"
                            );
                            access_token = Some(t);
                        }
                        Ok(None) => {
                            debug!("bearer refresh returned no token; keeping previous");
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                "bearer refresh failed; retrying with previous token"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// One bring-up + run-the-event-loop attempt. Caller (`run()` above)
/// owns the retry policy and the parsed profile (re-parsing on every
/// retry would re-read disk + XML for no benefit). Returning
/// [`AttemptOutcome`] rather than `Result<()>` lets us distinguish
/// "config is wrong, stop retrying" from "network blip, try again."
async fn attempt(
    opts: &ConnectOptions,
    access_token: Option<&str>,
    refresh: Option<&BearerRefresh>,
    updates: &ConnectionUpdates,
    cancel: CancellationToken,
) -> AttemptOutcome {
    updates.status.send_replace(ConnectionStatus::Connecting);
    updates.pushed.send_replace(None);
    updates.metrics.send_modify(|metrics| {
        metrics.bytes = None;
        metrics.throughput = None;
        metrics.dns_servers.clear();
        metrics.dns_suffixes.clear();
    });
    let profile = &opts.profile;
    let Some(server) = profile.primary_server() else {
        return AttemptOutcome::Fatal(Error::Other("no server in profile".into()));
    };
    info!(server = %server.fqdn, "loaded profile");

    let auth_file = match build_auth_file(profile, access_token) {
        Ok(f) => f,
        Err(e) => return AttemptOutcome::Fatal(e),
    };

    let (mut process, endpoint) = match OpenVpnProcess::start(
        &opts.openvpn_binary,
        profile,
        auth_file.as_deref(),
        opts.verbose,
    )
    .await
    {
        Ok(started) => started,
        Err(e) => return AttemptOutcome::Fatal(e.into()),
    };

    // Every path after spawn drops the management stream, then reaps the child.
    let attached = tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        result = process.attach(endpoint) => Some(result),
    };
    let outcome = match attached {
        None => AttemptOutcome::Completed,
        Some(Err(e)) => AttemptOutcome::Fatal(e.into()),
        Some(Ok(mgmt)) => {
            drive_tunnel(
                mgmt,
                profile,
                auth_file.as_deref(),
                refresh,
                updates,
                &cancel,
            )
            .await
        }
    };
    match process.shutdown().await {
        Ok(status) => {
            info!(%status, "openvpn reaped");
            outcome
        }
        Err(e) => AttemptOutcome::Fatal(e.into()),
    }
}

async fn drive_tunnel(
    mut mgmt: ManagementClient,
    profile: &VpnProfile,
    auth_file: Option<&std::path::Path>,
    refresh: Option<&BearerRefresh>,
    updates: &ConnectionUpdates,
    cancel: &CancellationToken,
) -> AttemptOutcome {
    tokio::select! {
        () = cancel.cancelled() => return AttemptOutcome::Completed,
        result = mgmt.subscribe_and_release() => {
            if let Err(e) = result { return AttemptOutcome::Transient(e.into()); }
        }
    }
    // Keep the refresh future scoped to this attempt and its credentials file.
    let refresh_task = async {
        if let (Some(path), Some(r)) = (auth_file, refresh) {
            periodic_bearer_refresh(path, r).await;
        }
        std::future::pending::<()>().await;
    };
    tokio::pin!(refresh_task);

    let mut push_opts = None;
    let mut connected_state = None;
    let mut dns_manager = dns::new_manager();
    let mut route_manager = match RouteManager::new() {
        Ok(r) => r,
        Err(e) => return AttemptOutcome::Fatal(e.into()),
    };
    // DNS apply replaces; route apply diffs. Both are idempotent set-
    // replace, so we re-run them on every CONNECTED transition (not just
    // the first). This is load-bearing: on a SIGUSR1 reconnect openvpn
    // emits "Pulled options changed on restart" and closes-and-reopens
    // the tun device. Any routes we installed on the *previous* tun get
    // orphaned by the kernel when the interface goes away, and we never
    // see another PUSH_REPLY to retrigger an apply. Re-applying on every
    // CONNECTED catches that case — with `--pull`, openvpn's lifecycle
    // is PUSH_REPLY → tun open + ifconfig → STATE:CONNECTED, so the new
    // tun is live by the time the event fires.
    let mut have_connected = false;
    let mut reneg_creds = RenegCreds::for_profile(profile);
    // Traffic samples are scoped to this child and its monotonic clock.
    let mut traffic = Traffic::default();
    // Surface the most recent fatal/transient failure on the status
    // RPC. CONNECTED clears it; break-out arms below set it before
    // they break.
    let record_error = |msg: &str| {
        updates.metrics.send_if_modified(|m| {
            if m.last_error.as_deref() == Some(msg) {
                return false;
            }
            m.last_error = Some(msg.to_string());
            true
        });
    };
    // Watch for wifi↔ethernet handoffs / sleep-wake / adapter cycles
    // so we can soft-restart openvpn the moment the network moves,
    // instead of waiting 60+s for keepalive to time out. Failure to
    // open the watcher (sandboxing, capability missing) is non-fatal
    // — we just lose the snappy-reconnect property.
    let mut netmon = match NetMon::new().await {
        Ok(w) => Some(w),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "netmon unavailable; tunnel will rely on \
                 openvpn keepalive for network-change recovery"
            );
            None
        }
    };
    // Liveness watchdog — see [`watchdog`] module docs. `interval_at`
    // delays the first tick by one period so the verdict isn't always
    // `Ok` on a zero-elapsed clock; `Skip` so a slow DNS/route apply
    // on CONNECTED doesn't queue up a burst of catch-up ticks.
    let mut watchdog = Watchdog::new(tokio::time::Instant::now());
    let mut watchdog_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + watchdog::TICK, watchdog::TICK);
    watchdog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let outcome = loop {
        tokio::select! {
            biased;

            () = cancel.cancelled() => {
                info!("shutdown requested");
                break AttemptOutcome::Completed;
            }
            () = &mut refresh_task => unreachable!("periodic refresh never completes"),

            // Netmon signal — wifi → ethernet hand-off, sleep/wake.
            // SIGUSR1 is openvpn's soft-restart signal: keeps the tunnel
            // session state, just re-runs TLS over the now-current path.
            // Only fires after we've connected — pre-CONNECTED, openvpn
            // is still establishing and a soft restart would race.
            reason = async {
                match netmon.as_mut() {
                    Some(w) => w.next_change().await,
                    // No watcher → park forever; the outer select keeps
                    // running the other arms.
                    None => std::future::pending().await,
                }
            }, if have_connected => {
                // Healthy-link gate: a spurious netmon signal (e.g. an
                // unrelated interface flapping while our tunnel is
                // happily passing traffic) shouldn't reassign the
                // tunnel IP and break every long-lived TCP session.
                // If the link looks alive, log and skip.
                let healthy = {
                    let status = updates.status.borrow();
                    link_appears_healthy(
                        &status,
                        traffic.previous.as_ref(),
                        traffic.last_rx_advance,
                    )
                };
                if healthy {
                    info!(
                        ?reason,
                        "netmon signal but link is healthy; skipping soft-restart"
                    );
                    continue;
                }
                info!(?reason, "network change detected; soft-restarting tunnel");
                // Refresh the AAD bearer in the auth-user-pass file
                // before SIGUSR1. macOS DarkWake / long sleep freezes
                // `tokio::time::Instant`, so the periodic refresh task
                // can't tick while the laptop is asleep. On wake the
                // periodic schedule lags behind wall-clock by hours;
                // openvpn's reneg-after-SIGUSR1 would re-send the now-
                // stale cached bearer and the gateway would RST-loop
                // (the same failure shape the periodic refresh is
                // supposed to prevent). Pre-empting it here closes
                // that gap with one extra AAD silent-refresh per
                // netmon-driven restart -- cheap and only on the
                // recovery path (the healthy-gate has already cleared
                // us as "link is broken, must restart").
                if let (Some(r), Some(af)) = (refresh, auth_file)
                    && matches!(profile.clientauth.auth_type, azvpn_profile::AuthType::Aad)
                {
                    tokio::select! {
                        () = cancel.cancelled() => break AttemptOutcome::Completed,
                        () = refresh_bearer_into_file(af, r, "ahead of soft-restart") => {}
                    }
                }
                if let Err(e) = mgmt.send("signal SIGUSR1").await {
                    break AttemptOutcome::Transient(e.into());
                }
            }

            _ = watchdog_tick.tick() => {
                let verdict = watchdog.on_tick(tokio::time::Instant::now());
                if verdict.is_stuck() {
                    let msg = verdict.describe();
                    tracing::warn!("{msg}");
                    record_error(&msg);
                    break AttemptOutcome::Transient(Error::Other(msg));
                }
            }

            event = mgmt.read_event() => {
                let event = match event {
                    Ok(ev) => ev,
                    Err(e) => {
                        // Management socket dropped — openvpn may have
                        // crashed, or the network underneath collapsed.
                        // Treat as transient so the retry loop gets a
                        // chance to reestablish.
                        record_error(&format!("management socket dropped: {e}"));
                        break AttemptOutcome::Transient(e.into());
                    }
                };
                let configure = matches!(&event, Event::PushReply(_) | Event::State { state: VpnState::Connected, .. });
                match event {
                    Event::State { state, local_ip, remote_ip } => {
                        if state == VpnState::Connected {
                            if let (Some(watcher), Some(ip)) = (netmon.as_mut(), local_ip) {
                                watcher.set_self_ips([ip]);
                            }
                            connected_state = Some((ConnectionStatus::Ready { local_ip }, remote_ip));
                            updates.status.send_replace(ConnectionStatus::Configuring);
                            // The kernel may have reassigned old routes when the tun reopened.
                            if let Err(e) = route_manager.clear().await {
                                break AttemptOutcome::Fatal(e.into());
                            }
                        } else {
                            connected_state = None;
                            let was_ready = matches!(*updates.status.borrow(), ConnectionStatus::Ready { .. });
                            let next = ConnectionStatus::OpenVpn { state: state.clone(), local_ip };
                            if updates.status.send_if_modified(|current| replace_state(current, next)) {
                                watchdog.on_state_change(&state, tokio::time::Instant::now());
                                if is_real_reconnect_edge(was_ready, &state) {
                                    updates.metrics.send_modify(|m| {
                                        m.reconnects = m.reconnects.saturating_add(1);
                                        m.last_reconnect_at = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs());
                                    });
                                }
                            }
                            if state == VpnState::Exiting {
                                break AttemptOutcome::Transient(Error::Other("openvpn exited".into()));
                            }
                        }
                    }
                    Event::Hold => {
                        if let Err(e) = mgmt.hold_release().await {
                            record_error(&format!("hold-release failed: {e}"));
                            break AttemptOutcome::Transient(e.into());
                        }
                    }
                    Event::PasswordPrompt { realm: Realm::Other(name) } => {
                        tracing::warn!(realm = %name, "ignoring password prompt for non-Auth realm");
                    }
                    Event::PasswordPrompt { realm: Realm::Auth } => {
                        let Some((user, token)) = reneg_creds.response() else {
                            tracing::error!(
                                "gateway asked for re-auth credentials but no auth-token \
                                 has been issued — tunnel will likely drop. Profile may \
                                 need `auth-token` push on the gateway side, or \
                                 `reneg-sec 0` to disable renegotiation."
                            );
                            continue;
                        };
                        if let Err(e) = mgmt.send_auth(user, token).await {
                            break AttemptOutcome::Transient(e.into());
                        }
                        info!("responded to re-auth prompt with cached auth-token");
                    }
                    Event::AuthTokenIssued { token } => {
                        info!("gateway issued auth-token via management notification");
                        reneg_creds.set_token(token);
                    }
                    Event::PasswordVerificationFailed { realm } => {
                        tracing::error!(%realm, "gateway rejected credentials — terminal");
                        let msg =
                            format!("credentials rejected by gateway (realm {realm})");
                        record_error(&msg);
                        // Rejection won't fix by retrying with the same
                        // token — caller has to acquire a fresh AAD AT
                        // and re-issue connect().
                        break AttemptOutcome::Fatal(Error::Other(msg));
                    }
                    Event::Fatal(msg) => {
                        tracing::error!("openvpn fatal: {msg}");
                        let status_msg = format!("openvpn fatal: {msg}");
                        record_error(&status_msg);
                        // openvpn will exit on its own after emitting >FATAL:,
                        // so we don't need to signal it — just stop pumping
                        // events and let the wait() at loop exit reap it.
                        // FATAL is the umbrella for TLS / cert-chain /
                        // gateway-side errors that may or may not be
                        // transient. Without explicit classification of
                        // the message text, treat as transient so the
                        // retry loop gets a chance — at worst we burn
                        // the budget on a non-fixable issue and surface
                        // the final error to the caller.
                        break AttemptOutcome::Transient(Error::Other(status_msg));
                    }
                    Event::PushReply(opts) => {
                        let opts = *opts;
                        info!(
                            dns_servers = ?opts.dns_servers,
                            domain = ?opts.domain,
                            routes = opts.routes.len(),
                            has_auth_token = opts.auth_token.is_some(),
                            "received push options"
                        );
                        if let Err(e) = validation::push_reply_acceptable(&opts) {
                            tracing::error!(error = %e, "refusing push reply on crypto policy");
                            let msg = e.to_string();
                            record_error(&msg);
                            // Gateway-side misconfiguration — retrying
                            // gets the same cipher / compression, no point.
                            break AttemptOutcome::Fatal(e);
                        }
                        reneg_creds.absorb_push(&opts);
                        // Register the tun-local IP with netmon now so
                        // the imminent IfEvent::Up for our own tun is
                        // filtered. PushReply fires before kernel
                        // AssignIp; without this we'd SIGUSR1 the
                        // still-establishing tunnel. The CONNECTED-side
                        // call stays as a fallback for gateways that
                        // omit ifconfig from PushReply.
                        if let (Some(w), Some(ifc)) = (netmon.as_mut(), opts.ifconfig.as_ref()) {
                            w.set_self_ips([ifc.local]);
                        }
                        updates.pushed.send_replace(Some(opts.clone()));
                        push_opts = Some(opts);
                    }
                    Event::Info(msg) => {
                        info!(target: "openvpn", "{msg}");
                    }
                    Event::Log {level, message} => log_openvpn(level, &message),
                    Event::ByteCount { rx, tx } => {
                        traffic.record(rx, tx, &updates.metrics);
                    }
                }
                if configure && let (Some((state, peer)), Some(options)) = (&connected_state, &push_opts) {
                    updates.status.send_replace(ConnectionStatus::Configuring);
                    if let Err(e) = apply::tunnel_state(dns_manager.as_mut(), &mut route_manager, profile, options, *peer, &updates.metrics).await {
                        record_error(&e.to_string());
                        break AttemptOutcome::Fatal(e);
                    }
                    have_connected = true;
                    watchdog.on_state_change(&VpnState::Connected, tokio::time::Instant::now());
                    updates.metrics.send_modify(|m| m.last_error = None);
                    updates.status.send_if_modified(|current| replace_state(current, state.clone()));
                }
            }
        }
    };

    updates.status.send_replace(ConnectionStatus::Stopping);
    let routes = route_manager.clear().await;
    let dns = dns_manager.clear().await;
    if let Err(e) = routes {
        apply::record_cleanup_manifest(&route_manager);
        return AttemptOutcome::Fatal(e.into());
    }
    if let Err(e) = crate::cleanup::Manifest::remove(&crate::cleanup::default_path()) {
        tracing::warn!(error = %e, "failed to remove cleanup manifest");
    }
    if let Err(e) = dns {
        return AttemptOutcome::Fatal(e.into());
    }
    outcome
}

#[derive(Default)]
struct Traffic {
    previous: Option<ByteSample>,
    last_rx_advance: Option<std::time::Instant>,
}

impl Traffic {
    fn record(&mut self, rx: u64, tx: u64, metrics: &watch::Sender<ConnectionMetrics>) {
        let sample = ByteSample {
            rx,
            tx,
            at: std::time::Instant::now(),
        };
        if self.previous.is_some_and(|prev| rx > prev.rx) {
            self.last_rx_advance = Some(sample.at);
        }
        let rate = self
            .previous
            .and_then(|prev| throughput_between(prev, sample));
        self.previous = Some(sample);
        let bytes = Some(azvpn_ipc::ByteCount {
            rx_bytes: rx,
            tx_bytes: tx,
        });
        metrics.send_if_modified(|m| {
            if m.bytes == bytes && m.throughput == rate {
                return false;
            }
            m.bytes = bytes;
            m.throughput = rate;
            true
        });
    }
}

fn log_openvpn(level: LogLevel, message: &str) {
    match level {
        LogLevel::Fatal | LogLevel::Error => {
            tracing::error!(target: "openvpn", "{message}");
        }
        LogLevel::Warn => {
            tracing::warn!(target: "openvpn", "{message}");
        }
        LogLevel::Notice | LogLevel::Info | LogLevel::Unknown => {
            info!(target: "openvpn", "{message}");
        }
        LogLevel::Debug => {
            tracing::debug!(target: "openvpn", "{message}");
        }
        LogLevel::Verbose => {
            tracing::trace!(target: "openvpn", "{message}");
        }
    }
}

fn replace_state(current: &mut ConnectionStatus, next: ConnectionStatus) -> bool {
    if *current == next {
        return false;
    }
    *current = next;
    true
}

/// Refresh the bearer before OpenVPN's default hourly renegotiation.
const BEARER_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_mins(55);

async fn periodic_bearer_refresh(path: &std::path::Path, refresh: &BearerRefresh) {
    loop {
        tokio::time::sleep(BEARER_REFRESH_INTERVAL).await;
        refresh_bearer_into_file(path, refresh, "ahead of next openvpn renegotiation").await;
    }
}

/// Silent-refresh the AAD bearer and atomically rewrite the
/// auth-user-pass file with the result. `context` is a short
/// descriptor (e.g. `"ahead of soft-restart"`) interpolated into the
/// success/failure logs so the operator can tell from the journal
/// which trigger drove this refresh.
///
/// Best-effort: any failure is logged and swallowed. A persistent
/// auth-token problem surfaces through the existing watchdog →
/// transient-retry → bearer-refresh-between-attempts path.
async fn refresh_bearer_into_file(
    auth_file_path: &std::path::Path,
    refresh: &BearerRefresh,
    context: &'static str,
) {
    match refresh().await {
        Ok(Some(new_token)) => {
            match rewrite_auth_file(auth_file_path, AAD_AUTH_USERNAME, &new_token) {
                Ok(()) => info!(context, "refreshed auth-user-pass file"),
                Err(e) => tracing::warn!(
                    error = %e,
                    path = %auth_file_path.display(),
                    context,
                    "auth-user-pass refresh write failed",
                ),
            }
        }
        Ok(None) => debug!(context, "AAD refresh returned no new token"),
        Err(e) => tracing::warn!(error = %e, context, "AAD refresh failed"),
    }
}

/// Is the `prev_state → new_state` transition the kind of edge that
/// represents a real reconnect (vs openvpn-state-machine churn)?
///
/// Bump once per established-tunnel → recovery-needed transition.
/// Concretely: `Connected → Reconnecting`. Once we've left Connected,
/// further `Auth → Reconnecting`, `Resolve → Reconnecting`, etc. are
/// the natural state-machine churn of a single recovery attempt and
/// don't count.
fn is_real_reconnect_edge(was_connected_before: bool, new_state: &VpnState) -> bool {
    was_connected_before && matches!(new_state, VpnState::Reconnecting)
}

fn link_appears_healthy(
    status: &ConnectionStatus,
    prev_byte_sample: Option<&ByteSample>,
    last_rx_advance: Option<std::time::Instant>,
) -> bool {
    let connected = matches!(status, ConnectionStatus::Ready { .. });
    let bytecount_fresh =
        prev_byte_sample.is_some_and(|s| s.at.elapsed() < std::time::Duration::from_secs(10));
    let rx_progressing =
        last_rx_advance.is_some_and(|t| t.elapsed() < std::time::Duration::from_mins(1));
    connected && bytecount_fresh && rx_progressing
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

    use super::{ByteSample, ConnectionStatus, is_real_reconnect_edge, link_appears_healthy};
    use azvpn_openvpn::VpnState;

    #[test]
    fn reconnect_counts_only_the_connected_to_reconnecting_edge() {
        // The one real signal: we had a working tunnel and just lost it.
        assert!(is_real_reconnect_edge(true, &VpnState::Reconnecting));
    }

    #[test]
    fn reconnect_does_not_count_initial_failure_before_any_connected() {
        // Pre-Connected attempts that go Auth → Reconnecting (or
        // similar) aren't a "tunnel needed to come back" event —
        // they're "tunnel never came up." Counter stays at 0.
        for state in [
            VpnState::Reconnecting,
            VpnState::Auth,
            VpnState::Connecting,
            VpnState::Wait,
            VpnState::Resolve,
            VpnState::TcpConnect,
            VpnState::Exiting,
        ] {
            assert!(
                !is_real_reconnect_edge(false, &state),
                "pre-Connected state {state:?} should not count as reconnect",
            );
        }
    }

    #[test]
    fn reconnect_does_not_count_recovery_state_churn() {
        // The 50k-bumps-in-8min bug. Once we've left Connected, the
        // recovery sequence cycles Reconnecting → Resolve → TcpConnect
        // → Auth → fail → Reconnecting at high frequency when the
        // network underneath is gone. Every back-edge into
        // Reconnecting is a real openvpn state transition but NOT a
        // user-visible reconnect. `was_connected_before` is false for
        // all of these because we never returned to Connected.
        for state in [
            VpnState::Reconnecting,
            VpnState::Auth,
            VpnState::Resolve,
            VpnState::TcpConnect,
            VpnState::Wait,
        ] {
            assert!(
                !is_real_reconnect_edge(false, &state),
                "in-recovery churn state {state:?} should not count",
            );
        }
    }

    #[test]
    fn reconnect_does_not_count_clean_shutdown() {
        // Connected → Exiting is the clean-disconnect path (user did
        // `azvpn down`, openvpn got SIGTERM). The tunnel is going
        // away, not coming back.
        assert!(!is_real_reconnect_edge(true, &VpnState::Exiting));
    }

    fn open_vpn_status(state: VpnState) -> ConnectionStatus {
        if state == VpnState::Connected {
            return ConnectionStatus::Ready { local_ip: None };
        }
        ConnectionStatus::OpenVpn {
            state,
            local_ip: Some("10.0.0.1".parse::<IpAddr>().unwrap()),
        }
    }

    #[test]
    fn healthy_when_connected_with_fresh_bytecount_and_recent_rx_advance() {
        let now = Instant::now();
        let sample = ByteSample {
            rx: 100,
            tx: 50,
            at: now,
        };
        assert!(link_appears_healthy(
            &open_vpn_status(VpnState::Connected),
            Some(&sample),
            Some(now),
        ));
    }

    #[test]
    fn not_healthy_when_state_is_reconnecting() {
        // Mid-soft-restart: definitely should NOT skip another signal,
        // because the existing reconnect hasn't established a working
        // path yet.
        let now = Instant::now();
        let sample = ByteSample {
            rx: 100,
            tx: 50,
            at: now,
        };
        assert!(!link_appears_healthy(
            &open_vpn_status(VpnState::Reconnecting),
            Some(&sample),
            Some(now),
        ));
    }

    #[test]
    fn not_healthy_when_bytecount_is_stale() {
        // Management socket hasn't emitted bytecount in >10s — could be
        // the socket itself wedged, or the data plane stopped. Defer
        // to the watchdog/restart path rather than silently masking.
        let now = Instant::now();
        let stale = ByteSample {
            rx: 100,
            tx: 50,
            at: now.checked_sub(Duration::from_secs(11)).unwrap(),
        };
        assert!(!link_appears_healthy(
            &open_vpn_status(VpnState::Connected),
            Some(&stale),
            Some(now),
        ));
    }

    #[test]
    fn not_healthy_when_rx_has_not_advanced_recently() {
        // Bytecount keeps emitting at idle but rx counter is flat for
        // >60s. We can't tell "user idle on a working tunnel" from
        // "tunnel silently lost the data plane"; conservative answer
        // is to restart and let the next sample prove it works.
        let now = Instant::now();
        let sample = ByteSample {
            rx: 100,
            tx: 50,
            at: now,
        };
        assert!(!link_appears_healthy(
            &open_vpn_status(VpnState::Connected),
            Some(&sample),
            Some(now.checked_sub(Duration::from_secs(61)).unwrap()),
        ));
    }

    #[test]
    fn not_healthy_with_no_samples_yet() {
        // Brand-new attempt: no bytecount has arrived. Always treat
        // as "needs restart" — there's nothing to protect.
        assert!(!link_appears_healthy(
            &open_vpn_status(VpnState::Connected),
            None,
            None,
        ));
    }

    #[test]
    fn not_healthy_when_idle_state() {
        let now = Instant::now();
        let sample = ByteSample {
            rx: 100,
            tx: 50,
            at: now,
        };
        assert!(!link_appears_healthy(
            &ConnectionStatus::Idle,
            Some(&sample),
            Some(now)
        ));
    }
}
