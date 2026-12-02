# azvpn roadmap

azvpn exists so private DNS names resolve on macOS and people can bring up an Azure P2S VPN from a terminal, a headless Linux host, or another program. The original macOS investigation found that the official client read profile DNS suffixes but omitted them from `NEDNSSettings.matchDomains` in versions 2.4.0 through 2.8.100. Compatibility work should preserve the workflows that motivated this project. See the [project overview](README.md).

## Implemented

| Area | Current behavior |
| --- | --- |
| Rust API and CLI | Both use the same [daemon client](crates/client/src/lib.rs) for `up`, `down`, `status`, `info`, `pushed`, and `version`. It negotiates the wire version before returning a handle. Consumers can use a Git or path dependency. |
| Profiles and sign-in | The CLI imports and selects profiles, supports Entra browser and headless device-code flows, and honors the profile’s sign-in cache setting. Saved sessions support silent refresh. Windows also has silent device SSO through WAM and certificate selection and signing from the user or machine Personal store. Live validation still needed for those Windows paths is listed below. |
| Tunnel lifecycle | The privileged daemon supervises the patched OpenVPN child. `up` waits for tunnel readiness. `down` waits for cleanup and child exit. The supervisor bounds graceful shutdown and can kill and reap a stuck child. The daemon authorizes mutating calls, records cleanup state, and can restore a saved target after reboot. Ephemeral requests skip saving the target. |
| Routing and gateway identity | Profile includes and excludes and a bare `redirect-gateway` feed route setup and teardown. Linux uses rtnetlink, macOS uses the routing socket, and Windows uses IP Helper. Azure gateway aliases resolve to an exact expected certificate name. A certificate for a different gateway fails verification. |
| DNS | macOS installs per-domain files in `/etc/resolver`. Linux uses per-link domains and servers with systemd-resolved. The direct `resolv.conf` fallback is system-wide and restores its backup on orderly teardown if the file is still ours. Windows installs NRPT rules for VPN domains. |
| Visibility and recovery | Session reports expose state, traffic counters, reconnects, and the last connection error. The connection loop monitors stalls and link changes. The CLI exposes gateway pushes, DNS lookup, sign-in, and Graph queries. |
| Installation and updates | Homebrew on Apple Silicon, DEB/RPM on x86-64 Linux, and MSI on x86-64 Windows. Services use launchd, systemd, and SCM. Windows handles SCM stop and preshutdown. The MSI build supports signing when credentials are configured. `azvpn update` drives Homebrew and APT and gives manual guidance for other installs. |

## Remaining work

### Tunnel and DNS behavior

- Verify Windows behavior for `block-outside-dns` and `dhcp-option ADAPTER_DOMAIN_SUFFIX` with the bundled OpenVPN. Record what it already applies before adding host configuration.
- Verify the final negotiated data cipher against policy for `data-ciphers` and `data-ciphers-fallback`. The current check inspects the cipher in the gateway push.
- Audit all settings when a reconnect changes the push, including removal of obsolete routes and DNS settings. Lower-priority directive coverage includes `explicit-exit-notify` and `inactive`.
- Recover the Linux direct DNS backup after an abrupt daemon exit while preserving edits by other DNS managers. Orderly teardown and per-link resolved cleanup are already covered.
- Improve the captive-portal probe. Today one HTTP HEAD request determines the result.

### Daemon and operator experience

- Expose daemon state changes to subscribers and add `azvpn watch`. The core already signals state transitions, but the public daemon queries return snapshots. Add actionable health warnings and `status --json`.
- Decide how a saved connected target should recover after the current connection attempt budget is exhausted. Preserve the distinction between reporting a failed user request and resuming a saved target.
- Add shell completions and install them with packages. Native updates for RPM, pacman, and MSI remain open.
- Extend watchdog coverage to wedged host operations such as DNS apply, route apply, and profile loading. Add an early Unix privilege check and prevent a second Unix daemon from taking over a live socket. Windows already checks elevation and claims the first pipe instance.
- Extend schema versioning and migrations beyond the target file to the daemon token cache and cleanup manifest. Define safe handling of unsupported versions.
- Validate proxy behavior for Entra, Graph, and ARM HTTP requests. Add OpenVPN gateway proxy support.

### Diagnostics, packaging, and maintenance

- Cover secrets across persisted logs and bound retained log **bytes** before implementing `azvpn bugreport`. OpenVPN diagnostics already have redaction. macOS and Windows rotate daily and keep up to seven files, and Linux uses journald. A support bundle should include redacted state, recent logs, pushed settings, and component versions.
- Add `azvpn doctor` for local preflight, including daemon compatibility, bundled OpenVPN, tunnel availability, sign-in state, routes, and DNS. Allow temporary component-level debug logging and capture panic and fatal-signal diagnostics.
- Add the Arch AUR package, macOS signing and notarization, and a user-facing feature comparison.
- Add opt-in live gateway and Entra integration tests alongside the local fixtures. Remaining developer tooling includes a CI-equivalent `bin/check`, `cargo-vet`, library-specific missing-doc checks, and pretty development logs.

### Parity work that needs evidence

| Item | Remaining work and evidence needed |
| --- | --- |
| Certificate authentication | Validate against a real Azure certificate gateway. Exercise a LocalSystem daemon using a **different signed-in user’s** non-exportable key. Embedded client certificate material and macOS/Linux key stores still need implementation and representative profiles. |
| Brokered sign-in | Verify a successful Windows device-SSO connection from an Entra-joined desktop. The Windows broker path exists. Managed macOS Company Portal integration is open. |
| Paired-profile failover | Multiple OpenVPN remotes are supported. The parser reads `secondaryProfileName` and `highavailability`. Obtain a real paired profile and observe when the official client switches profiles before implementing that behavior. |
| Commercial-cloud client ID | The default uses the audience and accepts a profile override. Confirm the official client’s public-client ID with a live OAuth capture before changing the default. |

## Deferred

- **Graph/ARM refresh-token rotation.** Revisit `cloud::exchange_for` if a Graph or ARM exchange demonstrably leaves the saved refresh token stale. VPN sign-in already handles its own refresh results.
- **Competing VPNs claiming the same DNS suffix.** Use the platform resolver’s ordinary domain-selection behavior. We have deferred custom tie-breaking between VPNs. Applying and clearing our own settings without disturbing another VPN remains a requirement.

## Decided against

- **Sharing Microsoft Office family refresh tokens (FOCI).** Keep azvpn’s credentials independent. Sharing the cache would widen the impact of a compromised token.
- **A userspace network stack or an OpenVPN data-plane rewrite.** The daemon supervises upstream OpenVPN and integrates routes and DNS with the host so other applications can use the tunnel. Use native platform APIs for network changes.
- **A kill switch, LAN blocking, and traffic obfuscation.** These conflict with the project’s focus on access to corporate infrastructure alongside ordinary host networking.
- **Intel macOS releases.** macOS distribution targets Apple Silicon. Linux arm64 is also outside the current release matrix.

The former native-build-only decision was superseded for Windows. The release pipeline cross-compiles the Windows bundle with Nix and MinGW.

## Compatibility risks to track

Changes to Azure profile schemas, gateway negotiation, and Entra authentication can invalidate behavior observed in existing profiles. Upgrade the pinned OpenVPN deliberately and recheck gateway identity, management events, and negotiated settings. Exercise the systemd-resolved D-Bus calls across supported Linux versions, including hosts with another VPN. The direct-file backend only applies on hosts where azvpn can manage that file.

[Microsoft profile configuration](https://learn.microsoft.com/en-us/azure/vpn-gateway/azure-vpn-client-optional-configurations) · [Azure VPN Client release notes](https://learn.microsoft.com/en-us/azure/vpn-gateway/azure-vpn-client-versions) · [Apple match domains](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains) · [Mullvad client](https://github.com/mullvad/mullvadvpn-app) · [Tailscale](https://github.com/tailscale/tailscale) · [Wintun](https://www.wintun.net/)
