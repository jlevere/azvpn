//! `AzvpnApi` implementation. The daemon owns the connection state
//! machine; the RPC handlers are thin views over [`DaemonState`].

use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use azvpn_auth::{
    ExposeSecret, SecretString, Token, aad_cache_key, daemon_cache::DaemonTokenCache,
};
use azvpn_core::commands::connect::{self, BearerRefresh, ConnectOptions, ConnectionStatus};
use azvpn_core::metrics::ConnectionMetrics;
use azvpn_core::target::{self, State as TargetState, TargetState as Target};
use azvpn_ipc::{
    AzvpnApi, ClientIdentity, DisconnectOutcome, DownRequest, InfoReport, IpcError, PushOptions,
    StatusReport, UpRequest, VpnProfile,
};
use azvpn_openvpn::VpnState;
use azvpn_profile::AuthType;
use tarpc::context::Context;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;
use tracing::error;

use crate::routes;

/// Process-wide daemon state. Single active connection at a time —
/// matches openvpn's mgmt-interface single-client constraint and the
/// physical reality of one tunnel device per host.
pub struct DaemonState {
    active: Mutex<Option<ActiveConnection>>,
    user_intent_seen: CancellationToken,
    shutting_down: CancellationToken,
    openvpn_binary: PathBuf,
    target_path: PathBuf,
}

struct ActiveConnection {
    cancel: CancellationToken,
    status_rx: watch::Receiver<ConnectionStatus>,
    pushed_rx: watch::Receiver<Option<PushOptions>>,
    metrics_rx: watch::Receiver<ConnectionMetrics>,
    server_fqdn: String,
    profile_label: String,
    #[cfg(windows)]
    certificate_owner: Option<(String, u32)>,
    profile: Arc<VpnProfile>,
    started_at: u64,
}

#[derive(Clone)]
pub struct AzvpndServer {
    state: Arc<DaemonState>,
    /// Caller identity for the current connection. `None` on the
    /// base server (boot-time converge has no peer); `Some` on the
    /// per-connection clones the accept loop creates via
    /// [`with_identity`].
    identity: Option<Arc<ClientIdentity>>,
}

impl AzvpndServer {
    pub fn new(openvpn_binary: PathBuf) -> Self {
        Self {
            state: Arc::new(DaemonState {
                active: Mutex::new(None),
                user_intent_seen: CancellationToken::new(),
                shutting_down: CancellationToken::new(),
                openvpn_binary,
                target_path: target::default_path(),
            }),
            identity: None,
        }
    }

    /// Clone the base server with `identity` attached. The accept
    /// loop calls this per accepted connection so each RPC handler
    /// can consult [`AzvpndServer::require_admin`] to gate mutating
    /// operations. The underlying `DaemonState` Arc is shared, so
    /// this is cheap and concurrent-safe.
    #[must_use]
    pub fn with_identity(&self, identity: ClientIdentity) -> Self {
        Self {
            state: self.state.clone(),
            identity: Some(Arc::new(identity)),
        }
    }

    /// Reject the current RPC if the caller isn't admin. The `None`
    /// branch (permit) is reserved for `try_converge`-spawned work
    /// that runs without an IPC peer; every RPC arriving via the
    /// accept loop has an identity attached.
    fn require_admin(&self, operation: &str) -> Result<(), IpcError> {
        let Some(identity) = self.identity.as_deref() else {
            return Ok(());
        };
        if identity.is_admin() {
            return Ok(());
        }
        Err(IpcError::PermissionDenied {
            operation: operation.to_owned(),
            caller: identity.display(),
        })
    }

    fn save_target(&self, target: &Target) -> Result<(), IpcError> {
        target
            .save(&self.state.target_path)
            .map_err(|e| IpcError::Io(format!("saving connection target: {e}")))
    }

    /// Admission and target persistence share the active-slot lock. No RPC
    /// holds it while waiting for host configuration or teardown.
    pub async fn start_connection(&self, req: UpRequest, origin: Origin) -> Result<(), IpcError> {
        let mut active = self.state.active.lock().await;
        if self.state.shutting_down.is_cancelled() {
            return Err(IpcError::Other("daemon is shutting down".into()));
        }
        if matches!(origin, Origin::Boot) && self.state.user_intent_seen.is_cancelled() {
            return Err(IpcError::Other("startup target superseded".into()));
        }
        if req.profile.clientauth.auth_type == AuthType::Certificate
            && let Some(cert) = &req.profile.clientauth.cert
        {
            cert.validate_store_selector()
                .map_err(|e| IpcError::Profile(e.to_string()))?;
        }
        #[cfg(windows)]
        let certificate_owner = if req.profile.clientauth.auth_type == AuthType::Certificate
            && req
                .profile
                .clientauth
                .cert
                .as_ref()
                .map(|cert| cert.store)
                .unwrap_or_default()
                == azvpn_profile::CertificateStore::User
        {
            let Some(ClientIdentity::Windows(user)) = self.identity.as_deref() else {
                return Err(IpcError::Profile(
                    "user certificate connections require a signed-in caller".into(),
                ));
            };
            Some((user.sid.clone(), user.session_id))
        } else {
            None
        };
        #[cfg(windows)]
        if active
            .as_ref()
            .is_some_and(|conn| conn.certificate_owner != certificate_owner)
        {
            return Err(IpcError::AlreadyConnected);
        }
        if let Some(conn) = active.as_ref()
            && (conn.cancel.is_cancelled()
                || conn.profile_label != req.profile_label
                || *conn.profile != req.profile)
        {
            return Err(IpcError::AlreadyConnected);
        }
        let server_fqdn = req
            .profile
            .primary_server()
            .ok_or_else(|| IpcError::Profile("no server in profile".into()))?
            .fqdn
            .clone();

        if matches!(origin, Origin::User) {
            self.state.user_intent_seen.cancel();
            if !req.ephemeral {
                self.save_target(&target_from_up(&req))?;
                stash_daemon_rt(&req);
            }
        }
        if let Some(conn) = active.as_ref() {
            let status = conn.status_rx.clone();
            let cancel = conn.cancel.clone();
            drop(active);
            return wait_ready(status, &cancel).await;
        }

        let refresh = build_bearer_refresh(&req, &origin);
        let profile = Arc::new(req.profile);
        let opts = ConnectOptions {
            profile: profile.clone(),
            profile_label: req.profile_label.clone(),
            openvpn_binary: self.state.openvpn_binary.clone(),
            #[cfg(windows)]
            certificate_owner: certificate_owner.clone(),
            verbose: req.verbose,
        };

        let cancel = CancellationToken::new();
        let (status_tx, status) = watch::channel(ConnectionStatus::Idle);
        let (pushed_tx, pushed_rx) = watch::channel(None);
        let (metrics_tx, metrics_rx) = watch::channel(ConnectionMetrics::default());
        *active = Some(ActiveConnection {
            cancel: cancel.clone(),
            status_rx: status.clone(),
            pushed_rx,
            metrics_rx,
            server_fqdn,
            profile,
            #[cfg(windows)]
            certificate_owner,
            profile_label: req.profile_label,
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        });

        let worker = tokio::spawn(connect::run(
            opts,
            req.access_token,
            refresh,
            connect::ConnectionUpdates {
                status: status_tx.clone(),
                pushed: pushed_tx,
                metrics: metrics_tx,
            },
            cancel.clone(),
        ));
        let state = self.state.clone();
        tokio::spawn(async move {
            let result = match worker.await {
                Ok(result) => result.map_err(|e| IpcError::OpenVpn(e.to_string())),
                Err(e) => Err(IpcError::Other(format!("connection task: {e}"))),
            };
            let terminal = match &result {
                Ok(()) => ConnectionStatus::Stopped,
                Err(e) => {
                    error!(error = %e, "connection ended");
                    ConnectionStatus::Failed(e.to_string())
                }
            };
            let mut active = state.active.lock().await;
            active.take();
            status_tx.send_replace(terminal);
        });
        drop(active);
        wait_ready(status, &cancel).await
    }

    /// The macOS binary watcher defers daemon replacement until the slot is free.
    #[cfg(target_os = "macos")]
    pub async fn has_active_connection(&self) -> bool {
        self.state.active.lock().await.is_some()
    }

    pub async fn shutdown(&self) -> Result<(), IpcError> {
        let active = self.state.active.lock().await;
        self.state.shutting_down.cancel();
        let completion = active.as_ref().map(ActiveConnection::stop);
        drop(active);
        if let Some(done) = completion {
            wait_stopped(done).await?;
        }
        Ok(())
    }
}

impl AzvpnApi for AzvpndServer {
    fn version(self, _: Context) -> impl Future<Output = String> {
        std::future::ready(env!("CARGO_PKG_VERSION").to_owned())
    }

    fn wire_version(self, _: Context) -> impl Future<Output = u32> {
        std::future::ready(azvpn_ipc::WIRE_VERSION)
    }

    async fn up(self, _: Context, req: UpRequest) -> Result<(), IpcError> {
        self.require_admin("up")?;
        self.start_connection(req, Origin::User).await
    }

    async fn down(self, _: Context, req: DownRequest) -> Result<DisconnectOutcome, IpcError> {
        self.require_admin("down")?;
        let active = self.state.active.lock().await;
        self.state.user_intent_seen.cancel();
        let persisted = if req.ephemeral {
            Ok(())
        } else {
            let mut target = Target::load(&self.state.target_path);
            target.state = TargetState::Disconnected;
            self.save_target(&target)
        };
        let completion = active.as_ref().map(ActiveConnection::stop);
        drop(active);
        let outcome = if let Some(done) = completion {
            wait_stopped(done).await?;
            DisconnectOutcome::Disconnected
        } else {
            DisconnectOutcome::NotConnected
        };
        persisted?;
        Ok(outcome)
    }

    async fn status(self, _: Context) -> Result<Option<StatusReport>, IpcError> {
        let active = self.state.active.lock().await;
        Ok(active.as_ref().map(build_status))
    }

    async fn info(self, _: Context) -> Result<InfoReport, IpcError> {
        let active = self.state.active.lock().await;
        let status = active.as_ref().map(build_status);
        // Drop the lock before the async routes call so a concurrent
        // status/pushed RPC isn't blocked while we read the kernel
        // table.
        drop(active);

        let local_ip = status.as_ref().and_then(|s| s.local_ip);
        let view = routes::collect(local_ip)
            .await
            .map_err(|e| IpcError::Other(format!("routes: {e}")))?;
        Ok(InfoReport {
            status,
            tunnel_interface: view.interface,
            tunnel_routes: view.routes,
        })
    }

    async fn pushed(self, _: Context) -> Result<Option<PushOptions>, IpcError> {
        let active = self.state.active.lock().await;
        Ok(active.as_ref().and_then(|c| c.pushed_rx.borrow().clone()))
    }
}

pub enum Origin {
    User,
    Boot,
}

impl ActiveConnection {
    fn stop(&self) -> watch::Receiver<ConnectionStatus> {
        self.cancel.cancel();
        self.status_rx.clone()
    }
}

async fn wait_stopped(mut status: watch::Receiver<ConnectionStatus>) -> Result<(), IpcError> {
    let terminal = status
        .wait_for(|s| matches!(s, ConnectionStatus::Stopped | ConnectionStatus::Failed(_)))
        .await
        .map_err(|_| IpcError::Other("lost connection task".into()))?;
    if let ConnectionStatus::Failed(reason) = &*terminal {
        return Err(IpcError::OpenVpn(reason.clone()));
    }
    Ok(())
}

async fn wait_ready(
    mut status: watch::Receiver<ConnectionStatus>,
    cancel: &CancellationToken,
) -> Result<(), IpcError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(IpcError::Other("connection stopped before ready".into())),
        terminal = status.wait_for(|s| up_result(s).is_some()) => {
            let state = terminal.map_err(|_| IpcError::Other("lost connection status".into()))?;
            up_result(&state).expect("waited for up result")
        }
    }
}

fn up_result(status: &ConnectionStatus) -> Option<Result<(), IpcError>> {
    match status {
        ConnectionStatus::Ready { .. } => Some(Ok(())),
        ConnectionStatus::Failed(reason) => Some(Err(IpcError::OpenVpn(reason.clone()))),
        ConnectionStatus::Stopped => Some(Err(IpcError::Other(
            "connection stopped before ready".into(),
        ))),
        _ => None,
    }
}

fn build_status(conn: &ActiveConnection) -> StatusReport {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(conn.started_at, |d| d.as_secs());
    let uptime_secs = now.saturating_sub(conn.started_at);
    let (state, local_ip) = current_state_and_ip(conn);
    let metrics = conn.metrics_rx.borrow().clone();
    StatusReport {
        server_fqdn: conn.server_fqdn.clone(),
        profile_label: conn.profile_label.clone(),
        started_at: conn.started_at,
        uptime_secs,
        local_ip,
        state,
        dns_suffixes: metrics.dns_suffixes,
        dns_servers: metrics.dns_servers,
        bytes: metrics.bytes,
        throughput: metrics.throughput,
        reconnects: metrics.reconnects,
        last_reconnect_at: metrics.last_reconnect_at,
        last_error: metrics.last_error,
    }
}

/// Read both the current openvpn state and the tunnel-local IP in one
/// `status_rx.borrow()` — same lock, consistent snapshot.
fn current_state_and_ip(conn: &ActiveConnection) -> (Option<VpnState>, Option<IpAddr>) {
    if conn.cancel.is_cancelled() {
        return (Some(VpnState::Exiting), None);
    }
    match &*conn.status_rx.borrow() {
        ConnectionStatus::Ready { local_ip } => (Some(VpnState::Connected), *local_ip),
        ConnectionStatus::Stopping => (Some(VpnState::Exiting), None),
        ConnectionStatus::Configuring => (Some(VpnState::AddRoutes), None),
        ConnectionStatus::OpenVpn { state, local_ip } => (Some(state.clone()), *local_ip),
        _ => (None, None),
    }
}

/// Build the per-retry bearer-refresh hook for [`connect::run`]. For
/// AAD profiles, each retry-loop iteration calls this to silent-refresh
/// against the daemon-scope RT cache, so a fresh AT lands in the next
/// openvpn child's `auth-user-pass` file. Cert / username-pass profiles
/// (and AAD profiles missing an `<aad>` block) return `None`.
fn build_bearer_refresh(req: &UpRequest, origin: &Origin) -> Option<BearerRefresh> {
    let profile = &req.profile;
    if profile.clientauth.auth_type != AuthType::Aad {
        return None;
    }
    let aad = profile.clientauth.aad.as_ref()?;
    if (req.ephemeral && matches!(origin, Origin::User)) || !aad.permits_saved_signin() {
        let refresh_token = Arc::new(Mutex::new(SecretString::from(req.refresh_token.clone()?)));
        let config = azvpn_auth::AadConfig::from(aad);
        return Some(Arc::new(move || {
            let config = config.clone();
            let refresh_token = refresh_token.clone();
            Box::pin(async move {
                let mut current = refresh_token.lock().await;
                let grant = azvpn_auth::RefreshGrant::new(&config.tenant_id, config.client_id())
                    .map_err(|e| e.to_string())?;
                let token = grant
                    .exchange(current.expose_secret(), &config.default_scope())
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(rotated) = token.refresh_token {
                    *current = rotated;
                }
                Ok(Some(token.access_token.expose_secret().to_owned()))
            })
        }));
    }
    // Arc the captures so each invocation bumps a refcount instead of
    // deep-cloning a parsed-XML profile + cache-key strings.
    let key = Arc::new(aad_cache_key(profile)?);
    let profile = Arc::new(profile.clone());
    Some(Arc::new(move || {
        let key = Arc::clone(&key);
        let profile = Arc::clone(&profile);
        Box::pin(async move {
            DaemonTokenCache::for_profile(&key)
                .silent_refresh(&profile)
                .await
                .map(|t| Some(t.access_token.expose_secret().to_owned()))
                .map_err(|e| e.to_string())
        })
    }))
}

/// Persist the AAD refresh token into the daemon-scope cache so a
/// reboot-time converge can refresh silently without going through
/// the user's browser. No-op for cert / username-pass / radius
/// profiles, or when the request didn't carry an RT (interactive
/// flow that only returned an AT).
fn stash_daemon_rt(req: &UpRequest) {
    let (Some(rt), Some(key)) = (req.refresh_token.as_deref(), aad_cache_key(&req.profile)) else {
        return;
    };
    // AT is empty on disk: converge always silent-refreshes from the
    // RT rather than reusing the cached AT, so saving the bearer here
    // would be a needless extra copy of a 1h-expiring credential.
    let token = Token {
        access_token: SecretString::from(String::new()),
        expires_at: SystemTime::now() + Duration::from_hours(1),
        refresh_token: Some(SecretString::from(rt.to_owned())),
    };
    DaemonTokenCache::for_profile(&key).save(&token);
}

/// Build the desired target-state record for an `Up` request, ready
/// to persist via [`Target::save`]. Pure construction — keeps the RPC
/// handler short and reusable shape ready for unit tests if F.3 lands
/// retry orchestration that needs to synthesize one of these.
fn target_from_up(req: &UpRequest) -> Target {
    Target {
        schema_version: target::SCHEMA_VERSION,
        state: TargetState::Connected,
        profile: Some(req.profile.clone()),
        profile_label: Some(req.profile_label.clone()),
        verbose: req.verbose,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt as _;

    fn request(label: &str) -> UpRequest {
        UpRequest {
            profile_label: label.into(),
            profile: VpnProfile::from_xml(r"<AzVpnProfile><serverlist><ServerEntry><fqdn>gw.example.invalid</fqdn></ServerEntry></serverlist><clientauth><type>cert</type><cert><store>machine</store></cert></clientauth></AzVpnProfile>").unwrap(),
            access_token: None, refresh_token: None,
            verbose: false, ephemeral: false,
        }
    }

    async fn active_server(
        dir: &std::path::Path,
    ) -> (
        AzvpndServer,
        watch::Sender<ConnectionStatus>,
        CancellationToken,
    ) {
        let mut server = AzvpndServer::new(PathBuf::new());
        Arc::get_mut(&mut server.state).unwrap().target_path = dir.join("target.json");
        let req = request("A");
        server.save_target(&target_from_up(&req)).unwrap();
        let (status, status_rx) = watch::channel(ConnectionStatus::Configuring);
        let cancel = CancellationToken::new();
        *server.state.active.lock().await = Some(ActiveConnection {
            cancel: cancel.clone(),
            status_rx,
            metrics_rx: watch::channel(ConnectionMetrics::default()).1,
            pushed_rx: watch::channel(None).1,
            #[cfg(windows)]
            certificate_owner: None,
            profile_label: req.profile_label,
            profile: Arc::new(req.profile),
            server_fqdn: "gw.example.invalid".into(),
            started_at: 0,
        });
        (server, status, cancel)
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn user_certificate_requires_a_caller_before_saving_target() {
        let tmp = tempfile::tempdir().unwrap();
        let mut server = AzvpndServer::new(PathBuf::new());
        Arc::get_mut(&mut server.state).unwrap().target_path = tmp.path().join("target.json");
        let mut req = request("user certificate");
        req.profile.clientauth.cert.as_mut().unwrap().store = azvpn_profile::CertificateStore::User;
        let result = server.start_connection(req, Origin::Boot).await;
        assert!(matches!(result, Err(IpcError::Profile(_))));
        assert!(!server.state.target_path.exists());
    }

    #[tokio::test]
    async fn rejected_up_preserves_target_and_same_profile_waits_for_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let (server, status, _) = active_server(tmp.path()).await;
        let result = server
            .clone()
            .up(tarpc::context::current(), request("B"))
            .await;
        assert!(matches!(result, Err(IpcError::AlreadyConnected)));
        assert_eq!(
            Target::load(&server.state.target_path)
                .profile_label
                .as_deref(),
            Some("A")
        );
        let waiting = server.up(tarpc::context::current(), request("A"));
        tokio::pin!(waiting);
        assert!(waiting.as_mut().now_or_never().is_none());
        status.send_replace(ConnectionStatus::Ready { local_ip: None });
        waiting.await.unwrap();
    }

    #[tokio::test]
    async fn down_waits_for_this_connections_teardown_and_reports_failure() {
        for failed in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let (server, status, cancel) = active_server(tmp.path()).await;
            let down = server
                .clone()
                .down(tarpc::context::current(), DownRequest { ephemeral: false });
            tokio::pin!(down);
            assert!(down.as_mut().now_or_never().is_none());
            assert!(cancel.is_cancelled());
            assert_eq!(
                Target::load(&server.state.target_path).state,
                TargetState::Disconnected
            );
            status.send_replace(ConnectionStatus::Stopping);
            assert!(down.as_mut().now_or_never().is_none());
            server.state.active.lock().await.take();
            status.send_replace(if failed {
                ConnectionStatus::Failed("cleanup failure".into())
            } else {
                ConnectionStatus::Stopped
            });
            let result = down.await;
            if failed {
                assert!(matches!(result, Err(IpcError::OpenVpn(_))));
            } else {
                assert!(matches!(result, Ok(DisconnectOutcome::Disconnected)));
            }
        }
    }
}
