# azvpn

A command-line client for Azure point-to-site VPNs on macOS, Linux, and Windows. Connect to an Azure VPN Gateway or Virtual WAN OpenVPN endpoint, sign in with Microsoft Entra ID from a desktop or headless shell, and use private DNS names from your applications.

![Installing azvpn on Debian, granting the user access, starting the service, and importing a VPN profile named work.](docs/cli-demo.gif)

After this setup, log back in for the group change to take effect, then run `azvpn up --profile work` to sign in and connect.

## Install

The packages include the CLI, the background service (`azvpnd`), and the patched OpenVPN binary. Linux and Windows packages are available on the [releases page](https://github.com/jlevere/azvpn/releases/latest).

**macOS · Apple Silicon**

```sh
brew install jlevere/tap/azvpn
sudo azvpn install-daemon
```

**Linux · x86-64**

From the directory containing the downloaded package, run the command for your distribution.

```sh
sudo apt install ./azvpn_*_amd64.deb       # Debian or Ubuntu
```

```sh
sudo dnf install ./azvpn-*.x86_64.rpm      # Fedora or RHEL
```

Give your account access to the daemon and start it. Log out and back in for the group change to take effect.

```sh
sudo usermod -aG azvpn "$USER"
sudo systemctl enable --now azvpn
```

**Windows · x86-64**

Run the MSI and approve elevation. The installer registers and starts the Windows service.

## Connect

Download the VPN client profile package from your gateway in Azure, or ask your administrator for it. Extract the package and locate the XML file for your authentication method. For Entra ID this is usually `azurevpnconfig.xml` or `azurevpnconfig_aad.xml`. [Azure profile files](https://learn.microsoft.com/en-us/azure/vpn-gateway/azure-vpn-client-optional-configurations)

From the directory containing the XML, import it once and give it a short name. Use the filename from your package.

```sh
azvpn profile import ./azurevpnconfig.xml --name work
azvpn up --profile work
azvpn status
```

`up` handles sign-in. It opens a browser on a desktop or offers device-code sign-in in a headless shell. To choose device code explicitly, run `azvpn up --profile work --auth device-code`. To sign in ahead of time, use `azvpn login --profile work`.

The daemon keeps the tunnel running after the CLI exits and saves the connection as the target for the next startup. Run `down` to disconnect and clear the saved target.

```sh
azvpn down
```

For a one-off session, use `azvpn up --ephemeral` and `azvpn down --ephemeral` to leave the saved target alone. You can pass an XML path directly to `--profile`, or omit it when exactly one profile is registered.

## Inspect a connection

| Command | What it shows |
| --- | --- |
| `azvpn status` | Connection state, uptime, traffic counters, and the last connection error |
| `azvpn info` | Session details, cached identity, DNS settings, and tunnel routes |
| `azvpn pushed` | Settings received from the gateway, including DNS servers and routes |
| `azvpn dns lookup HOST` | How the system resolver answers for a hostname |
| `azvpn profile list` | Registered profiles and their paths |
| `azvpn whoami` | The identity in the cached Entra token |

Run `azvpn --help` for the full command list, including Microsoft Graph queries. Each command also accepts `--help`.

## Platform notes

- **Split DNS.** macOS uses per-domain files in `/etc/resolver`, Linux uses per-link settings with systemd-resolved, and Windows uses NRPT rules. On Linux hosts using the direct `/etc/resolv.conf` fallback, DNS changes are system-wide.
- **Windows authentication.** Builds from `main` add device SSO (`--auth device-sso`) and certificate authentication from the user or machine Personal store (`--cert-store user` or `--cert-store machine`). These options are newer than v0.2.3. See the [roadmap](PLAN.md) for platform coverage and remaining validation.

## Develop or embed

The CLI handles interactive sign-in. The daemon supervises OpenVPN and applies routes and DNS. Other Rust applications can use the same async [daemon client](crates/client/src/lib.rs) to bring a tunnel up, read its status, or take it down. It uses tarpc over a Unix socket or a Windows named pipe.

Build the workspace with Rust 1.95 or newer. With Nix, you can also build the matching OpenVPN binary.

```sh
nix develop
cargo build --release
nix build .#openvpn-azvpn -o result-openvpn
```

For a development daemon, set `AZVPND_OPENVPN` to the absolute path of `result-openvpn/bin/openvpn` in the daemon’s environment. The patch allows OpenVPN to accept long Entra tokens. Packaging and release commands are listed by `cargo xtask --help`.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
