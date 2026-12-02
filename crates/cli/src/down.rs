//! `azvpn down` — sends a Down RPC to the daemon. By default, persists
//! the user's intent (target state = Disconnected) so a reboot doesn't
//! reconnect. `--ephemeral` skips the persist step — useful for
//! "power-cycle the tunnel for debugging without clearing my intent."

use azvpn_client::{Client, DisconnectOutcome, DownRequest};

use crate::Result;

pub async fn run(ephemeral: bool) -> Result<()> {
    let client = Client::connect().await?;
    let outcome = client.down(DownRequest { ephemeral }).await?;
    match outcome {
        DisconnectOutcome::NotConnected => eprintln!("not connected"),
        DisconnectOutcome::Disconnected => eprintln!("disconnected"),
    }
    Ok(())
}
