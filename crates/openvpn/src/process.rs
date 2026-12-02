use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use azvpn_profile::VpnProfile;
use futures::StreamExt as _;
use tokio::io::AsyncRead;
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::task::JoinSet;
use tokio_util::codec::{FramedRead, LinesCodec, LinesCodecError};
use tokio_util::sync::CancellationToken;

use crate::{ConfigBuilder, Error, ManagementClient};

/// The private config stays alive until the child has been reaped.
pub struct OpenVpnProcess {
    child: Child,
    _config: tempfile::NamedTempFile,
    attached: CancellationToken,
    output: JoinSet<()>,
}

/// A one-use endpoint reserved before spawning the child.
pub struct ManagementEndpoint {
    listener: TcpListener,
    cookie: String,
}

impl ManagementEndpoint {
    async fn accept(self) -> Result<ManagementClient, Error> {
        let (stream, _) = self.listener.accept().await?;
        drop(self.listener);
        let mut client = ManagementClient::new(stream);
        // OpenVPN caches private config 'echo' values. Verify this peer read
        // the child's config before subscribing to events or sending credentials.
        client.verify_cookie(&self.cookie).await?;
        Ok(client)
    }
}

impl OpenVpnProcess {
    pub async fn start(
        binary: &Path,
        profile: &VpnProfile,
        auth_file: Option<&Path>,
        verbose: bool,
        #[cfg(windows)] owner: Option<(&str, u32)>,
    ) -> Result<(Self, ManagementEndpoint), Error> {
        let command = Command::new(binary);
        #[cfg(windows)]
        let command = certificate_command(command, profile, owner)?;
        Self::launch(command, |addr| {
            let mut builder = ConfigBuilder::new(profile, addr);
            if let Some(path) = auth_file {
                builder = builder.auth_user_pass_file(path);
            }
            if verbose {
                builder = builder.verb(5);
            }
            builder.build()
        })
        .await
    }

    async fn launch(
        mut command: Command,
        config_for: impl FnOnce(std::net::SocketAddr) -> String,
    ) -> Result<(Self, ManagementEndpoint), Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|e| Error::Other(format!("management cookie: {e}")))?;
        let cookie = format!("{:032x}", u128::from_ne_bytes(bytes));
        let mut config = tempfile::Builder::new().suffix(".ovpn").tempfile()?;
        writeln!(
            config,
            "{}echo {cookie}",
            config_for(listener.local_addr()?)
        )?;
        let mut child = command
            .arg("--config")
            .arg(config.path())
            .arg("--suppress-timestamps")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(Error::ProcessStart)?;
        let attached = CancellationToken::new();
        let mut output = JoinSet::new();
        output.spawn(drain_child_output(
            child.stdout.take().expect("piped stdout"),
            attached.clone(),
        ));
        output.spawn(drain_child_output(
            child.stderr.take().expect("piped stderr"),
            attached.clone(),
        ));
        tracing::info!(pid = child.id(), "started openvpn");
        Ok((
            Self {
                child,
                _config: config,
                attached,
                output,
            },
            ManagementEndpoint { listener, cookie },
        ))
    }

    pub async fn attach(
        &mut self,
        endpoint: ManagementEndpoint,
    ) -> Result<ManagementClient, Error> {
        tokio::select! {
            status = self.child.wait() => {
                let code = status?.code();
                // Flush startup diagnostics. An inherited pipe held by a descendant
                // must not prevent us from reporting this child's exit.
                let _ = tokio::time::timeout(Duration::from_millis(250), async { while self.output.join_next().await.is_some() {} }).await;
                Err(Error::UnexpectedExit(code))
            },
            result = tokio::time::timeout(Duration::from_secs(5), endpoint.accept()) => {
                let peer = result.map_err(|_| Error::Management("timed out attaching to openvpn".into()))??;
                self.attached.cancel();
                Ok(peer)
            }
        }
    }

    /// Closing the management-client socket asks OpenVPN to stop. Give it a
    /// grace period, then terminate and reap even if it ignored the disconnect.
    pub async fn shutdown(mut self) -> Result<std::process::ExitStatus, Error> {
        if let Ok(status) = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await {
            return Ok(status?);
        }
        tracing::warn!("openvpn did not exit on management disconnect; terminating child");
        if let Err(e) = self.child.start_kill() {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            return Err(e.into());
        }
        Ok(self.child.wait().await?)
    }
}

#[cfg(windows)]
fn certificate_command(
    mut command: Command,
    profile: &VpnProfile,
    owner: Option<(&str, u32)>,
) -> Result<Command, Error> {
    for var in [
        "AZVPN_CERT_CALLER_SID",
        "AZVPN_CERT_CALLER_SESSION",
        "AZVPN_CERT_THUMBPRINT",
        "AZVPN_CERT_ISSUER",
    ] {
        command.env_remove(var);
    }
    if profile.clientauth.auth_type != azvpn_profile::AuthType::Certificate {
        return Ok(command);
    }
    let cert = profile.clientauth.cert.clone().unwrap_or_default();
    cert.validate_store_selector()
        .map_err(|e| Error::Other(e.to_string()))?;
    if cert.store == azvpn_profile::CertificateStore::User {
        let (sid, session) = owner.ok_or_else(|| {
            Error::Other(
                "the user certificate store requires a signed-in caller; run azvpn up".into(),
            )
        })?;
        command
            .env("AZVPN_CERT_CALLER_SID", sid)
            .env("AZVPN_CERT_CALLER_SESSION", session.to_string());
    }
    if let Some(hash) = cert.hash.filter(|s| !s.trim().is_empty()) {
        let hash: String = hash
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != ':')
            .collect();
        command.env("AZVPN_CERT_THUMBPRINT", hash);
    }
    if let Some(issuer) = cert.issuer.filter(|s| !s.trim().is_empty()) {
        command.env("AZVPN_CERT_ISSUER", issuer);
    }
    Ok(command)
}

/// Surface early diagnostics from either pipe, including under Windows SCM.
/// Once attached, the management stream supplies structured, filtered logs.
/// Continue draining both pipes so a full buffer cannot stall the child.
async fn drain_child_output(pipe: impl AsyncRead + Unpin, attached: CancellationToken) {
    let mut lines = FramedRead::new(pipe, LinesCodec::new_with_max_length(65_536));
    while !attached.is_cancelled() {
        match lines.next().await {
            Some(Ok(line)) if !attached.is_cancelled() => {
                tracing::info!(target: "openvpn", "{}", crate::management::diagnostic(&line));
            }
            Some(Ok(_) | Err(LinesCodecError::MaxLineLengthExceeded)) => {}
            Some(Err(_)) | None => break,
        }
    }
    let _ = tokio::io::copy(&mut lines.into_inner(), &mut tokio::io::sink()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Uses a held, null-device session. The test never releases the hold,
    /// opens a tunnel, changes routes, or needs an Azure account.
    #[tokio::test]
    #[ignore = "set AZVPN_TEST_OPENVPN to a bundled OpenVPN binary"]
    async fn packaged_child_attaches_and_exits_on_management_close() {
        let binary = std::env::var_os("AZVPN_TEST_OPENVPN").expect("set AZVPN_TEST_OPENVPN");
        let (mut child, endpoint) = OpenVpnProcess::launch(Command::new(&binary), |addr| {
            format!("dev null\nremote 127.0.0.1 9\nnobind\nifconfig-noexec\nroute-noexec\nmanagement {} {}\nmanagement-client\nmanagement-hold\n", addr.ip(), addr.port())
        }).await.unwrap();
        let mut peer = child.attach(endpoint).await.unwrap();
        peer.configure_held().await.unwrap();
        drop(peer);
        assert!(child.shutdown().await.unwrap().success());
    }

    #[tokio::test]
    async fn reports_child_exit_before_attachment() {
        let (mut child, endpoint) =
            OpenVpnProcess::launch(Command::new(std::env::current_exe().unwrap()), |_| {
                String::new()
            })
            .await
            .unwrap();
        // The Rust test runner exits on the child's OpenVPN-only options.
        assert!(matches!(
            child.attach(endpoint).await,
            Err(Error::UnexpectedExit(_))
        ));
        assert!(!child.shutdown().await.unwrap().success());
    }
}
