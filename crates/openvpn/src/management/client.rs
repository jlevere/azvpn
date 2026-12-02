//! Framed transport for the child's management stream.
use futures::StreamExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio_util::codec::{FramedRead, LinesCodec};

use super::event::{Event, parse_line};
use crate::Error;

pub struct ManagementClient {
    lines: FramedRead<OwnedReadHalf, LinesCodec>,
    writer: OwnedWriteHalf,
}

impl ManagementClient {
    pub(crate) fn new(stream: TcpStream) -> Self {
        let (reader, writer) = stream.into_split();
        Self {
            lines: FramedRead::new(reader, LinesCodec::new_with_max_length(65_536)),
            writer,
        }
    }

    async fn next_line(&mut self) -> Result<String, Error> {
        self.lines
            .next()
            .await
            .ok_or_else(|| Error::Management("management connection closed".into()))?
            .map_err(|e| Error::Management(e.to_string()))
    }

    pub(crate) async fn verify_cookie(&mut self, cookie: &str) -> Result<(), Error> {
        self.send("echo all").await?;
        let mut matched = false;
        loop {
            let line = self.next_line().await?;
            if line == "END" {
                return if matched {
                    Ok(())
                } else {
                    Err(Error::Management("unexpected management peer".into()))
                };
            }
            if let Some((timestamp, value)) = line.split_once(',')
                && timestamp.parse::<u64>().is_ok()
            {
                matched |= value == cookie;
            }
        }
    }

    pub async fn send(&mut self, cmd: &str) -> Result<(), Error> {
        // Command arguments and raw incoming lines can contain credentials.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            self.writer.write_all(cmd.as_bytes()).await?;
            self.writer.write_all(b"\n").await
        })
        .await
        .map_err(|_| Error::Management("management write timed out".into()))??;
        Ok(())
    }

    /// Send the `username "Auth" …` + `password "Auth" …` pair openvpn
    /// expects in response to a `>PASSWORD:Need 'Auth' …` prompt.
    pub async fn send_auth(&mut self, username: &str, password: &str) -> Result<(), Error> {
        let username = quote_argument(username)?;
        let password = quote_argument(password)?;
        self.send(&format!("username \"Auth\" {username}")).await?;
        self.send(&format!("password \"Auth\" {password}")).await?;
        Ok(())
    }

    pub async fn subscribe_and_release(&mut self) -> Result<(), Error> {
        self.configure_held().await?;
        self.hold_release().await
    }

    pub(crate) async fn configure_held(&mut self) -> Result<(), Error> {
        // Before releasing the initial hold only management notifications can
        // interleave with acknowledgments; no tunnel events have started yet.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for cmd in ["state on", "log on", "bytecount 1", "hold off"] {
                self.send(cmd).await?;
                loop {
                    let line = self.next_line().await?;
                    if line.starts_with("SUCCESS:") {
                        break;
                    }
                    if line.starts_with("ERROR:") || line.starts_with(">FATAL:") {
                        return Err(Error::Management(format!("openvpn rejected {cmd}")));
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::Management("timed out configuring management".into()))?
    }

    pub async fn hold_release(&mut self) -> Result<(), Error> {
        self.send("hold release").await
    }

    pub async fn read_event(&mut self) -> Result<Event, Error> {
        loop {
            let line = self.next_line().await?;
            if let Some(event) = parse_line(line.trim()) {
                return Ok(event);
            }
        }
    }
}

fn quote_argument(value: &str) -> Result<String, Error> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(Error::Management(
            "invalid control character in credential".into(),
        ));
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    use tokio::net::TcpListener;

    use super::ManagementClient;

    async fn peer_pair() -> (ManagementClient, tokio::net::TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, peer) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        (ManagementClient::new(client.unwrap()), peer.unwrap().0)
    }

    #[tokio::test]
    async fn preserves_partial_event_when_another_select_branch_wins() {
        use tokio::io::AsyncWriteExt as _;
        let (mut client, mut peer) = peer_pair().await;
        peer.write_all(b">BYTECOUNT:42,").await.unwrap();
        client.lines.get_ref().readable().await.unwrap();
        tokio::select! {
            biased;
            _ = client.read_event() => panic!("incomplete event"),
            () = std::future::ready(()) => {}
        }
        peer.write_all(b"99\n").await.unwrap();
        assert!(matches!(
            client.read_event().await.unwrap(),
            super::Event::ByteCount { rx: 42, tx: 99 }
        ));
    }

    #[tokio::test]
    async fn rejects_a_peer_without_the_private_config() {
        use tokio::io::AsyncWriteExt as _;
        let (mut client, mut peer) = peer_pair().await;
        peer.write_all(b"123,other\nEND\n").await.unwrap();
        assert!(client.verify_cookie("expected").await.is_err());
    }

    #[tokio::test]
    async fn startup_hold_is_disabled_before_release() {
        use tokio::io::AsyncWriteExt as _;
        let (mut client, peer) = peer_pair().await;
        let server = tokio::spawn(async move {
            let (reader, mut writer) = peer.into_split();
            let mut lines = BufReader::new(reader).lines();
            for expected in ["state on", "log on", "bytecount 1", "hold off"] {
                assert_eq!(lines.next_line().await.unwrap().unwrap(), expected);
                writer.write_all(b"SUCCESS: accepted\n").await.unwrap();
            }
            assert_eq!(lines.next_line().await.unwrap().unwrap(), "hold release");
        });
        client.subscribe_and_release().await.unwrap();
        server.await.unwrap();
    }
}
