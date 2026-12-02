use std::fmt::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::OnceLock;

use azvpn_profile::{TransportProtocol, VpnProfile};
use sha1::{Digest, Sha1};

/// SHA-1 thumbprint of the bundled root CA, computed at runtime from
/// the embedded PEM. Cached after first call so the cost is one-shot.
/// Callers compare this against a profile's `<servervalidation><cert>
/// <hash>` to fail fast on root-CA drift before openvpn returns an
/// opaque cert-chain error.
///
/// # Panics
/// Only on a corrupted PEM blob in the binary, which would mean a
/// build-time mistake we want to catch loudly.
pub fn bundled_root_ca_sha1() -> &'static str {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED.get_or_init(|| {
        let pem = pem::parse(DIGICERT_GLOBAL_ROOT_G2)
            .expect("DIGICERT_GLOBAL_ROOT_G2 is a hand-checked PEM constant");
        let mut hasher = Sha1::new();
        hasher.update(pem.contents());
        hex_lower(&hasher.finalize())
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

/// openvpn-friendly path rendering. On Windows the config parser
/// treats single backslashes inside an unquoted value as shell
/// escape sequences (`\n`, `\t`, ...), rejecting any path like
/// `C:\WINDOWS\SystemTemp\.tmpXXX` with a "Bad backslash usage"
/// error. openvpn 2.x accepts forward slashes interchangeably on
/// Windows, so we swap. On Unix this is a no-op — POSIX paths
/// don't contain backslashes.
fn normalize_path(path: &Path) -> String {
    let s = path.display().to_string();
    if cfg!(target_os = "windows") {
        s.replace('\\', "/")
    } else {
        s
    }
}

// DigiCert Global Root G2 — the CA used by Azure VPN P2S gateways.
const DIGICERT_GLOBAL_ROOT_G2: &str = "\
-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----";

pub struct ConfigBuilder<'a> {
    profile: &'a VpnProfile,
    management_addr: SocketAddr,
    auth_user_pass_file: Option<&'a Path>,
    verb: u8,
}

impl<'a> ConfigBuilder<'a> {
    pub fn new(profile: &'a VpnProfile, management_addr: SocketAddr) -> Self {
        Self {
            profile,
            management_addr,
            auth_user_pass_file: None,
            verb: 3,
        }
    }

    #[must_use]
    pub fn auth_user_pass_file(mut self, path: &'a Path) -> Self {
        self.auth_user_pass_file = Some(path);
        self
    }

    #[must_use]
    pub fn verb(mut self, level: u8) -> Self {
        self.verb = level;
        self
    }

    pub fn build(&self) -> String {
        let mut config = String::with_capacity(4096);

        let entries = &self.profile.serverlist.entries;
        let primary = &entries[0];
        let proto = match self.profile.transport_protocol() {
            TransportProtocol::Tcp => "tcp",
            TransportProtocol::Udp => "udp",
        };

        writeln!(config, "client").unwrap();
        writeln!(config, "dev tun").unwrap();
        // openvpn 2.6 on Windows ships with both tap-windows6 and
        // Wintun drivers. We bundle Wintun (signed by WireGuard LLC)
        // in the MSI and pin to it explicitly — `tap-windows6` would
        // require the legacy TAP driver we don't ship. wintun.dll
        // must live next to openvpn.exe (the bundle layout puts both
        // at <install>\openvpn\).
        #[cfg(target_os = "windows")]
        writeln!(config, "windows-driver wintun").unwrap();
        writeln!(config, "proto {proto}").unwrap();
        // Emit every <ServerEntry> as a `remote` line — openvpn 2.6
        // tries them in order and falls over to the next on connect
        // failure. Profiles with HA hubs carry multiple entries.
        for entry in entries {
            writeln!(config, "remote {} 443", entry.fqdn).unwrap();
        }
        writeln!(config, "resolv-retry infinite").unwrap();
        writeln!(config, "nobind").unwrap();
        writeln!(config, "remote-cert-tls server").unwrap();
        // OpenVPN applies one exact leaf CN pin to every remote in the profile.
        let azure_cn = azure_gateway_common_name(&primary.fqdn);
        let expected_cn = azure_cn.as_deref().unwrap_or(&primary.fqdn);
        writeln!(config, "verify-x509-name {expected_cn} name").unwrap();
        writeln!(config, "auth SHA256").unwrap();
        writeln!(config, "cipher AES-256-GCM").unwrap();
        writeln!(config, "persist-key").unwrap();
        writeln!(config, "persist-tun").unwrap();
        writeln!(config, "tls-version-min 1.2").unwrap();
        writeln!(config, "tls-timeout 30").unwrap();
        writeln!(config, "auth-nocache").unwrap();
        // Route installation is owned by `azvpn-core::route` (Rust →
        // net-route → kernel). openvpn still parses pushed routes and
        // emits them on the mgmt socket so we know what to install.
        writeln!(config, "route-noexec").unwrap();
        writeln!(config, "verb {}", self.verb).unwrap();
        writeln!(config).unwrap();

        writeln!(
            config,
            "management {} {}",
            self.management_addr.ip(),
            self.management_addr.port()
        )
        .unwrap();
        #[cfg(windows)]
        if self.profile.clientauth.auth_type == azvpn_profile::AuthType::Certificate {
            let store = self
                .profile
                .clientauth
                .cert
                .as_ref()
                .map(|cert| cert.store)
                .unwrap_or_default();
            let selector = match store {
                azvpn_profile::CertificateStore::User => "AZVPN-USER",
                azvpn_profile::CertificateStore::Machine => "AZVPN-MACHINE",
            };
            writeln!(config, "cryptoapicert {selector}").unwrap();
        }
        writeln!(config, "management-client").unwrap();
        writeln!(config, "management-hold").unwrap();
        if let Some(path) = self.auth_user_pass_file {
            // openvpn's config parser treats single backslashes as
            // shell-escapes (`\n`, `\t`, etc.). On Windows the
            // tempfile path is `C:\WINDOWS\SystemTemp\...` which
            // trips that parse and rejects the whole config with
            // "Bad backslash ('\') usage". openvpn 2.x accepts
            // forward slashes interchangeably with backslashes on
            // Windows, so we normalize the path before emitting.
            writeln!(config, "auth-user-pass {}", normalize_path(path)).unwrap();
        }
        writeln!(config).unwrap();

        writeln!(config, "<ca>").unwrap();
        write!(config, "{DIGICERT_GLOBAL_ROOT_G2}").unwrap();
        writeln!(config).unwrap();
        writeln!(config, "</ca>").unwrap();
        writeln!(config).unwrap();

        if let Some(secret) = self.tls_key() {
            writeln!(config, "key-direction 1").unwrap();
            writeln!(config, "<tls-auth>").unwrap();
            write!(config, "{secret}").unwrap();
            writeln!(config).unwrap();
            writeln!(config, "</tls-auth>").unwrap();
        }

        config
    }
}

impl ConfigBuilder<'_> {
    fn tls_key(&self) -> Option<String> {
        let hex = self
            .profile
            .servervalidation
            .as_ref()?
            .serversecret
            .as_deref()?;

        if hex.len() != 512 {
            return None;
        }

        let mut key = String::from("-----BEGIN OpenVPN Static key V1-----\n");
        for chunk in hex.as_bytes().chunks(32) {
            key.push_str(std::str::from_utf8(chunk).ok()?);
            key.push('\n');
        }
        key.push_str("-----END OpenVPN Static key V1-----");
        Some(key)
    }
}

/// Public Azure P2S uses an instance-specific routing hostname and a
/// gateway-specific certificate. Only translate the documented routing shape.
fn azure_gateway_common_name(fqdn: &str) -> Option<String> {
    const DOMAIN: &str = "vpn.azure.com";
    let fqdn = fqdn.strip_suffix('.').unwrap_or(fqdn);
    let (label, domain) = fqdn.split_once('.')?;
    if label.len() > 63 || !domain.eq_ignore_ascii_case(DOMAIN) {
        return None;
    }
    let label = label.to_ascii_lowercase();
    let (guid, instance) = label.strip_prefix("azuregateway-")?.rsplit_once('-')?;
    if guid.len() != 36
        || instance.is_empty()
        || !instance.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    let gateway = uuid::Uuid::try_parse(guid).ok()?;
    Some(format!("{gateway}.{DOMAIN}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use azvpn_profile::VpnProfile;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn gateway_identity_is_pinned_independently_of_the_routing_instance() {
        let gateway = "01234567-89ab-cdef-0123-456789abcdef";
        let other = "01234567-89ab-cdef-0123-456789abcdee";
        let remote = format!("azuregateway-{gateway}-0123456789ab.vpn.azure.com");
        let xml = format!(
            "<AzVpnProfile><serverlist><ServerEntry><fqdn>{remote}</fqdn></ServerEntry></serverlist><clientauth><type>cert</type></clientauth></AzVpnProfile>"
        );
        let profile = VpnProfile::from_xml(&xml).unwrap();
        let config = ConfigBuilder::new(&profile, "127.0.0.1:7505".parse().unwrap()).build();
        assert!(
            config
                .lines()
                .any(|line| line == format!("remote {remote} 443"))
        );
        let pins: Vec<_> = config
            .lines()
            .filter(|line| line.starts_with("verify-x509-name "))
            .collect();
        assert_eq!(
            pins,
            [format!("verify-x509-name {gateway}.vpn.azure.com name")]
        );
        assert_eq!(
            azure_gateway_common_name(&remote.replace(gateway, other)),
            Some(format!("{other}.vpn.azure.com"))
        );
        assert_eq!(
            azure_gateway_common_name(&format!("{}.", remote.to_ascii_uppercase())),
            Some(format!("{gateway}.vpn.azure.com"))
        );
    }

    #[test]
    fn unrecognized_routing_names_keep_the_exact_profile_hostname() {
        let guid = "01234567-89ab-cdef-0123-456789abcdef";
        for host in [
            format!("azuregateway-{guid}-abc.vpn.azure.com.example.net"),
            format!("azuregateway-{guid}-abc.extra.vpn.azure.com"),
            format!("azuregateway-{guid}-.vpn.azure.com"),
            format!("azuregateway-{guid}.vpn.azure.com"),
            format!("azuregateway-{guid}-bad!.vpn.azure.com"),
            "azuregateway-0123456789ab-cdef-0123-456789abcdef-abc.vpn.azure.com".into(),
            "custom.example.net".into(),
        ] {
            assert_eq!(azure_gateway_common_name(&host), None, "{host}");
        }
    }

    #[test]
    fn no_routes_section_when_clientconfig_empty() {
        let xml = r"<AzVpnProfile>
            <serverlist><ServerEntry><fqdn>gw.example.com</fqdn></ServerEntry></serverlist>
            <clientauth><type>certificate</type></clientauth>
        </AzVpnProfile>";
        let profile = VpnProfile::from_xml(xml).unwrap();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7505));
        let config = ConfigBuilder::new(&profile, addr).build();
        assert!(!config.contains("\nroute "));
    }

    #[test]
    fn build_config_from_profile() {
        let xml = r"<AzVpnProfile>
            <serverlist><ServerEntry><fqdn>gw.example.vpn.azure.com</fqdn></ServerEntry></serverlist>
            <clientauth><type>aad</type><aad>
                <issuer>https://sts.windows.net/00000000/</issuer>
                <tenant>https://login.microsoftonline.com/00000000/</tenant>
                <audience>41b23e61</audience>
            </aad></clientauth>
            <servervalidation>
                <serversecret>00000000000000000000000000000000111111111111111111111111111111112222222222222222222222222222222233333333333333333333333333333333444444444444444444444444444444445555555555555555555555555555555566666666666666666666666666666666777777777777777777777777777777778888888888888888888888888888888899999999999999999999999999999999aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbccccccccccccccccccccccccccccccccddddddddddddddddddddddddddddddddeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeffffffffffffffffffffffffffffffff</serversecret>
            </servervalidation>
        </AzVpnProfile>";

        let profile = VpnProfile::from_xml(xml).unwrap();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7505));
        let config = ConfigBuilder::new(&profile, addr).build();

        assert!(config.contains("remote gw.example.vpn.azure.com 443"));
        assert!(config.contains("proto tcp"));
        assert!(config.contains("management 127.0.0.1 7505"));
        assert!(config.contains("management-hold"));
        assert!(config.contains("BEGIN OpenVPN Static key V1"));
        assert!(config.contains("BEGIN CERTIFICATE"));
    }

    /// Profiles with HA gateways carry multiple <ServerEntry>s. openvpn
    /// 2.6 falls over to the next `remote` line on connect failure, so
    /// emitting them all is the whole feature.
    #[test]
    fn multi_server_profile_emits_all_remotes() {
        let xml = r"<AzVpnProfile>
            <serverlist>
                <ServerEntry><fqdn>primary.gw.example.com</fqdn></ServerEntry>
                <ServerEntry><fqdn>secondary.gw.example.com</fqdn></ServerEntry>
            </serverlist>
            <clientauth><type>cert</type></clientauth>
        </AzVpnProfile>";
        let profile = VpnProfile::from_xml(xml).unwrap();
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7505));
        let config = ConfigBuilder::new(&profile, addr).build();
        assert!(config.contains("remote primary.gw.example.com 443"));
        assert!(config.contains("remote secondary.gw.example.com 443"));
        // Single verify-x509-name on the primary — secondary will fail
        // the CN check if failover ever triggers to it, by design.
        assert_eq!(
            config.matches("verify-x509-name").count(),
            1,
            "should emit exactly one verify-x509-name directive"
        );
        assert!(config.contains("verify-x509-name primary.gw.example.com name"));
    }

    /// The bundled root's computed SHA-1 must equal `DigiCert` Global
    /// Root G2's well-known thumbprint. If the PEM constant ever gets
    /// silently swapped for a different cert this test fails loudly.
    #[test]
    fn bundled_root_thumbprint_is_digicert_g2() {
        assert_eq!(
            bundled_root_ca_sha1(),
            "df3c24f9bfd666761b268073fe06d1cc8d4f82a4"
        );
    }
}
