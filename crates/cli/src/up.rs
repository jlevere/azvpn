//! `azvpn up` — acquires an AAD access token (interactive browser
//! flow or device-code, per `--auth`), then asks the daemon to bring
//! the tunnel up and persist the user's intent so a reboot
//! re-converges.
//!
//! The CLI runs as the user and owns auth; the daemon runs as root and
//! owns the privileged tunnel work plus the target-state file. The two
//! talk over a Unix socket.
//!
//! `--profile <name|path>` accepts either a registered profile name
//! (see `azvpn profile import`) or a literal path to an XML file. If
//! omitted, the single registered profile is used; with zero or
//! multiple, an actionable error tells the user what to do.
//! `--ephemeral` skips the persist step for CI / one-shot use.

use azvpn_auth::ExposeSecret;
use azvpn_ipc::UpRequest;

use crate::Result;
use crate::auth_flow::{self, SessionStrategy};
use crate::daemon_client::{connect_to_daemon, connection_context};

pub use crate::auth_flow::AuthMode;

pub async fn run(
    profile_arg: Option<String>,
    verbose: bool,
    auth_mode: AuthMode,
    ephemeral: bool,
    cert_store: Option<azvpn_profile::CertificateStore>,
    cert_thumbprint: Option<String>,
) -> Result<()> {
    let mut resolved = auth_flow::resolve_profile(profile_arg.as_deref(), auth_mode)?;
    if cert_store.is_some() || cert_thumbprint.is_some() {
        if resolved.profile.clientauth.auth_type != azvpn_profile::AuthType::Certificate {
            return Err(azvpn_profile::Error::Validation(
                "certificate selection requires a certificate profile".into(),
            )
            .into());
        }
        let cert = resolved
            .profile
            .clientauth
            .cert
            .get_or_insert_with(Default::default);
        if let Some(store) = cert_store {
            cert.store = store;
        }
        if let Some(hash) = cert_thumbprint {
            cert.hash = Some(hash);
        }
        cert.validate_store_selector()?;
    }

    // Hint-only captive-portal probe. Warns if the network looks
    // intercepted; doesn't block — false positives (corporate proxies,
    // transient 5xx) shouldn't stop a legitimate connect.
    crate::captive::warn_if_mediated().await;

    let aad_tokens = auth_flow::acquire(
        &resolved.profile,
        auth_mode,
        SessionStrategy::UseCacheIfFresh,
    )
    .await?;

    let client = connect_to_daemon().await?;

    let req = UpRequest {
        profile_label: resolved.label,
        profile: resolved.profile,
        access_token: aad_tokens
            .access_token
            .map(|s| s.expose_secret().to_owned()),
        refresh_token: aad_tokens
            .refresh_token
            .map(|s| s.expose_secret().to_owned()),
        verbose,
        ephemeral,
    };

    if ephemeral {
        eprintln!("requesting one-shot connection from daemon (ephemeral)...");
    } else {
        eprintln!("requesting connection from daemon...");
    }
    client.up(connection_context(), req).await??;

    // Set-and-forget: daemon owns the tunnel now, CLI exits. Same
    // shape as `tailscale up` / `mullvad connect` — the user told
    // us what they want, the daemon converges to it.
    if ephemeral {
        eprintln!("connected (ephemeral). Run `azvpn down` to disconnect.");
    } else {
        eprintln!("connected. Run `azvpn down` to disconnect.");
    }
    Ok(())
}
