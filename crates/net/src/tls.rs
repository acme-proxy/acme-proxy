//! HTTPS termination for the server's own listener.
//!
//! RFC 8555 §6.1 expects ACME to be spoken over HTTPS. This module is the
//! alternative to putting a reverse proxy in front: with `server.tls.enabled`,
//! `server.bind_address` speaks TLS **instead of** cleartext HTTP — one listener,
//! not two. It is off by default, so an existing deployment is untouched.
//!
//! **Provisioning only.** Accepting connections — and handing one of these
//! acceptors to each handshake — belongs to [`crate::listener`], which owns a
//! socket that can be replaced and a TLS mode that can be switched off. The line
//! between the two is the one this module already drew for itself: resolving
//! configuration at startup on this side, the accept loop on the other.
//!
//! Shaped like the other subsystems (`signer`, `filter`,
//! [`crate::challenge`]): [`from_config`] resolves everything at startup — files
//! read or generated, certificate and key parsed, rustls configuration built — so
//! a broken setup stops the server instead of failing every connection later.
//! Its `Option` is the "disabled" case, which touches no disk at all.
//!
//! ## Certificate provisioning
//!
//! `cert_path`/`key_path` are loaded when **both** exist; otherwise a self-signed
//! certificate for the host of `server.base_url` is generated and written, the
//! way `signer::local_ca` provisions the CA and `sqlite.db` provisions
//! itself. The key is created `0600` (see [`acme_proxy_core::pemfile`]).
//!
//! ## Two rustls constraints
//!
//! 1. The crypto provider is passed **explicitly**, never installed as a process
//!    default — the same rule as [`crate::challenge::tls_alpn_01`], and for the
//!    same reason: `CryptoProvider::install_default` panics on a second call.
//! 2. `with_single_cert` parses the chain with `rustls-webpki`, which refuses an
//!    unrecognised *critical* extension. An ordinary server certificate is fine;
//!    a `tls-alpn-01` *responder* certificate is exactly what cannot be served
//!    this way (see `AcceptAnyServerCert` in [`crate::challenge::tls_alpn_01`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use time::OffsetDateTime;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};
use url::{Host, Url};

use acme_proxy_core::config::ServerConfig;
use acme_proxy_core::config::TlsConfig;
use acme_proxy_core::pemfile;

/// Validity of a generated self-signed certificate, in days (~10 years).
///
/// Long on purpose: nothing regenerates the file once it exists, so a short-lived
/// certificate would expire in silence years after anyone remembers where it came
/// from. An operator who wants a real lifecycle supplies their own files.
const SELF_SIGNED_VALIDITY_DAYS: i64 = 3653;

/// Backdating applied to `not_before`, to tolerate modest clock skew between
/// this server and a client — as in `signer::local_ca`.
const CLOCK_SKEW_ALLOWANCE: time::Duration = time::Duration::hours(1);

/// The `ring` crypto provider, the one every rustls configuration in the
/// workspace is built on: the listeners here, the outbound HTTP client, the
/// `tls-alpn-01` validator, IPAM, LDAP.
///
/// rustls 0.23.48 deprecates `crypto::ring::default_provider` because `ring`
/// has no ML-KEM, so it cannot offer post-quantum (hybrid `X25519MLKEM768`) key
/// exchange. The provider itself is unchanged and supported; the only
/// post-quantum path is `aws-lc-rs`, which ADR 0009
/// (`doc/src/dev/adr/0009-dependency-policy.md`) refuses. This is the one place
/// that deprecation is allowed, so moving off `ring` is a change to this
/// function and that ADR, not a hunt through call sites.
#[must_use]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}

/// Builds the TLS acceptor for the ACME listener, or `None` when HTTPS is
/// disabled. Called once at startup, so it may fail fast (the caller exits).
///
/// Takes the whole [`ServerConfig`] rather than its `tls` table alone: the two
/// warnings below are ACME-specific and need `base_url` to spot. Everything
/// after them is [`acceptor_from`], which the admin listener shares.
pub fn from_config(cfg: &ServerConfig) -> anyhow::Result<Option<TlsAcceptor>> {
    if !cfg.tls.enabled {
        warn!(
            event = "tls_disabled",
            outcome = "advisory",
            "serving ACME in cleartext: RFC 8555 §6.1 expects HTTPS, so either \
             enable server.tls or terminate TLS in front of this server"
        );
        return Ok(None);
    }

    // The JWS `url` check (RFC 8555 §6.4) is a string equality against
    // `base_url + path`, so a base URL still naming `http://` breaks every signed
    // request the moment this listener speaks TLS. The converse — `https://` with
    // TLS off — is the legitimate reverse-proxy setup, and says nothing.
    if cfg.base_url.starts_with("http://") {
        warn!(event = "tls_base_url_mismatch", outcome = "advisory", base_url = ?cfg.base_url,
              "server.base_url names http:// while TLS is enabled: signed requests \
               will be refused until it names https://");
    }

    Ok(Some(acceptor_from(
        &cfg.tls,
        &cfg.base_url,
        &cfg.bind_address,
        "acme",
    )?))
}

/// Builds the TLS acceptor for the web admin listener, or `None` when it is
/// disabled — or when the panel itself is off, which touches no disk.
///
/// The counterpart to [`from_config`], with the ACME-specific warnings replaced
/// by the one that matters here. Nothing warns about cleartext: for this
/// listener that combination is already refused outright at startup unless the
/// bind is loopback (see `webadmin::check_config`), and on loopback it
/// is the documented default rather than something to complain about on every
/// boot.
pub fn admin_from_config(
    cfg: &acme_proxy_core::config::AdminConfig,
) -> anyhow::Result<Option<TlsAcceptor>> {
    if !cfg.enabled || !cfg.tls.enabled {
        return Ok(None);
    }

    // `AdminTlsConfig` is a distinct type from `TlsConfig` (its defaults
    // differ), but the fields are the same four, so the shared builder takes
    // the parts rather than either struct.
    let tls = TlsConfig {
        enabled: cfg.tls.enabled,
        cert_path: cfg.tls.cert_path.clone(),
        key_path: cfg.tls.key_path.clone(),
        handshake_timeout: cfg.tls.handshake_timeout,
        acme: cfg.tls.acme.clone(),
    };
    Ok(Some(acceptor_from(
        &tls,
        &cfg.base_url,
        &cfg.bind_address,
        "admin",
    )?))
}

/// Loads or generates `cfg.cert_path`/`cfg.key_path` and builds the rustls
/// acceptor.
///
/// Knows nothing about ACME. `listener` (`"acme"` / `"admin"`) only labels the
/// log lines, so one socket's certificate churn is distinguishable from the
/// other's; the event *names* stay the same, because "a TLS certificate was
/// loaded" means the same thing on both — and `tls_enabled` is among the names
/// `tests/e2e/` watches for.
fn acceptor_from(
    cfg: &TlsConfig,
    host_url: &str,
    bind_address: &str,
    listener: &'static str,
) -> anyhow::Result<TlsAcceptor> {
    let cert_path = Path::new(&cfg.cert_path);
    let key_path = Path::new(&cfg.key_path);
    recover_pending_key(cert_path, key_path, listener)?;

    if cert_path.exists() && key_path.exists() {
        pemfile::warn_if_key_is_readable("tls_key_permissive", key_path);
        info!(event = "tls_cert_loaded", outcome = "success", listener = listener, cert_path = ?cfg.cert_path);
    } else {
        let (cert_pem, key_pem) = generate_self_signed(host_url)?;
        std::fs::write(cert_path, &cert_pem)
            .map_err(|error| anyhow::anyhow!("{}: {error}", cert_path.display()))?;
        pemfile::write_private_key(key_path, &key_pem)?;
        info!(event = "tls_cert_generated", outcome = "success", listener = listener, cert_path = ?cfg.cert_path, key_path = ?cfg.key_path);
    }

    // Read back what was just written rather than keeping the DER in hand: what
    // is served is then exactly what is on disk, on the first run as on every
    // later one.
    let chain = pemfile::read_certificates(cert_path)?;
    let key = pemfile::read_private_key(key_path)?;

    let provider = ring_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| anyhow::anyhow!("building the TLS server configuration: {error}"))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|error| {
            anyhow::anyhow!(
                "{} and {} are not a usable certificate/key pair: {error}",
                cert_path.display(),
                key_path.display()
            )
        })?;
    // `axum` is taken with its default features, which do not include `http2`:
    // advertising `h2` would promise a protocol this server does not speak.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    info!(event = "tls_enabled", outcome = "success", listener = listener, bind_address = ?bind_address, cert_path = ?cfg.cert_path);
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Generates a self-signed certificate for the host of `base_url`, returning the
/// certificate and key PEMs.
///
/// The host is the only name a client will ever ask for, which is why it is
/// derived rather than configured: a certificate for anything else would not be
/// accepted anyway, and an operator needing more names supplies their own files.
fn generate_self_signed(base_url: &str) -> anyhow::Result<(String, String)> {
    let url = Url::parse(base_url)
        .map_err(|error| anyhow::anyhow!("server.base_url is not a URL: {error}"))?;
    let host = match url
        .host()
        .ok_or_else(|| anyhow::anyhow!("server.base_url has no host: {base_url}"))?
    {
        Host::Domain(name) => name.to_string(),
        // `Host`'s own `Display` brackets an IPv6 address; `CertificateParams`
        // parses each name itself and would take `[::1]` for a DNS name.
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    };

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    // `new` turns anything that parses as an IP into an `IpAddress` SAN and
    // everything else into a `DnsName` one, which is exactly the split we want.
    let mut params = CertificateParams::new(vec![host.clone()])?;
    params
        .distinguished_name
        .push(DnType::CommonName, host.clone());
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let now = OffsetDateTime::now_utc();
    params.not_before = now - CLOCK_SKEW_ALLOWANCE;
    params.not_after = now + time::Duration::days(SELF_SIGNED_VALIDITY_DAYS);
    // rcgen's default serial — `SHA256(subjectPublicKey)[0..20]` — is unique
    // enough here: the key is freshly generated and signs one certificate. The
    // local CA needs a random one because it signs many, from the same key.

    let certificate = params.self_signed(&key_pair)?;
    Ok((certificate.pem(), key_pair.serialize_pem()))
}

/// Where a listener key being certified waits for its certificate:
/// `<key_path>.next`. See `acme_proxy_server::listener_cert`.
#[must_use]
pub fn pending_key_path(key_path: &Path) -> PathBuf {
    let mut path = key_path.as_os_str().to_owned();
    path.push(".next");
    PathBuf::from(path)
}

/// Finishes a certificate install cut short between its two writes.
///
/// A managed listener certificate is installed as two steps: the chain over
/// `cert_path`, then `<key_path>.next` renamed over `key_path`. A process
/// killed between them leaves a certificate whose key is still the pending
/// one, a pair `with_single_cert` refuses, so the next start would fail
/// before the manager that finishes the rename ever ran. So every TLS build
/// finishes it first: when the pending key is the one the certificate
/// certifies, it is renamed over `key_path`.
///
/// Anything short of that proof (no pending key, no certificate, a file that
/// does not parse, a key for another certificate) leaves both files alone:
/// a pending key that does not match is an order still in flight.
fn recover_pending_key(cert_path: &Path, key_path: &Path, listener: &str) -> anyhow::Result<()> {
    let pending = pending_key_path(key_path);
    let Ok(pem) = std::fs::read_to_string(&pending) else {
        return Ok(());
    };
    let (Ok(Some(served)), Ok(spki)) = (served_certificate(cert_path), key_spki(&pem)) else {
        return Ok(());
    };
    if served.spki != spki {
        return Ok(());
    }
    std::fs::rename(&pending, key_path)
        .map_err(|error| anyhow::anyhow!("{}: {error}", key_path.display()))?;
    info!(
        event = "tls_key_recovered",
        outcome = "success",
        listener = listener,
        key_path = ?key_path,
    );
    Ok(())
}

/// A listener key for `[server.tls.acme]` / `[admin.tls.acme]`: ECDSA P-256,
/// as PEM.
///
/// Generated by the process that serves the listener and never sent anywhere,
/// so its certificate can come from an endpoint while the key stays on this
/// host.
pub fn generate_listener_key() -> anyhow::Result<String> {
    Ok(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?.serialize_pem())
}

/// The CSR (DER) for `names` under `key_pem`, and the key's SPKI (DER): the
/// value the order's account is keyed by and the issued leaf must carry.
///
/// `CertificateParams::new` turns each name into a `dNSName` SAN, and the
/// subject is empty: the order's identifiers are the SANs (RFC 5280
/// §4.2.1.6), as in every leaf `local_ca` signs.
pub fn listener_csr(key_pem: &str, names: &[String]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    use rcgen::PublicKeyData;
    let key = KeyPair::from_pem(key_pem)?;
    let mut params = CertificateParams::new(names.to_vec())?;
    // Not left to `new`'s default, rcgen's placeholder `CN=rcgen self signed
    // cert`: a CA counts the CommonName among the names to certify, so a public
    // CA behind a `relay` endpoint refuses the order for good (#72). `relay`
    // and `custom` send the CSR as it is.
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    Ok((csr.der().to_vec(), key.subject_public_key_info()))
}

/// The SPKI (DER) of the key in `key_pem`.
pub fn key_spki(key_pem: &str) -> anyhow::Result<Vec<u8>> {
    use rcgen::PublicKeyData;
    Ok(KeyPair::from_pem(key_pem)?.subject_public_key_info())
}

/// What the listener currently serves, as far as deciding a renewal goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedCertificate {
    /// Hex, as `orders.cert_serial` stores it.
    pub serial: String,
    pub spki: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    /// The `dNSName` SANs, lowercased, in certificate order.
    pub names: Vec<String>,
}

/// Reads the leaf of the chain at `path`. `None` when there is no file; an
/// error when there is one that does not parse.
pub fn served_certificate(path: &Path) -> anyhow::Result<Option<ServedCertificate>> {
    if !path.exists() {
        return Ok(None);
    }
    let chain = pemfile::read_certificates(path)?;
    let leaf = chain
        .first()
        .ok_or_else(|| anyhow::anyhow!("{}: no certificate", path.display()))?;
    inspect_leaf(leaf).map(Some)
}

/// [`served_certificate`] over a leaf already in hand.
pub fn inspect_leaf(der: &[u8]) -> anyhow::Result<ServedCertificate> {
    use x509_parser::extensions::GeneralName;
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| anyhow::anyhow!("the certificate does not parse: {error}"))?;
    let names = match cert.subject_alternative_name() {
        Ok(Some(san)) => san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => Some(name.to_ascii_lowercase()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    // The same derivation `record_issuance` stored the order's columns with,
    // so the two compare byte for byte.
    let (serial, spki) = acme_proxy_core::cert::cert_serial_and_spki(der)
        .map_err(|error| anyhow::anyhow!("the certificate does not parse: {error}"))?;
    Ok(ServedCertificate {
        serial,
        spki,
        not_before: cert.tbs_certificate.validity.not_before.timestamp(),
        not_after: cert.tbs_certificate.validity.not_after.timestamp(),
        names,
    })
}

/// Everything one handshake needs, as a single swappable value.
///
/// The pair travels together because both halves come from the same `[tls]`
/// section and both are read at the same moment — the top of a handshake. Making
/// this the unit [`crate::listener`]'s accept loop reads is what lets a renewed
/// certificate and a changed `handshake_timeout` land without rebinding the
/// socket: a configuration reload publishes a new `TlsSettings` and the next
/// connection uses it, while connections already established are untouched.
///
/// That cell is an `Option`, and the absence is `tls.enabled = false` — which is
/// why turning TLS on or off is not a different listener type either.
#[derive(Clone)]
pub struct TlsSettings {
    pub acceptor: TlsAcceptor,
    pub handshake_timeout: Duration,
}

impl TlsSettings {
    /// An acceptor, and how long a client may take to finish its handshake.
    #[must_use]
    pub fn new(acceptor: TlsAcceptor, handshake_timeout: Duration) -> Self {
        Self {
            acceptor,
            handshake_timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acme_proxy_core::config::TlsConfig;
    use acme_proxy_core::testutil::TempDir;
    use std::fs;

    /// A scratch directory that removes itself, so a failing assertion cannot
    /// leave key material behind.
    /// A `ServerConfig` with TLS enabled, its material inside `dir`.
    fn tls_config(dir: &TempDir, base_url: &str) -> ServerConfig {
        ServerConfig {
            bind_address: "127.0.0.1:0".to_string(),
            base_url: base_url.to_string(),
            tls: TlsConfig {
                enabled: true,
                cert_path: dir.join("server.pem").display().to_string(),
                key_path: dir.join("server.key").display().to_string(),
                handshake_timeout: acme_proxy_core::config::ConfigDuration::from_millis(5_000),
                acme: Default::default(),
            },
            ..ServerConfig::default()
        }
    }

    /// `TlsAcceptor` is not `Debug`, so `unwrap_err` is unavailable.
    fn startup_error(result: anyhow::Result<Option<TlsAcceptor>>) -> String {
        match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("this configuration must not build"),
        }
    }

    /// An `AdminConfig` with the panel *and* its TLS on, material inside `dir`.
    fn admin_config(dir: &TempDir, base_url: &str) -> acme_proxy_core::config::AdminConfig {
        acme_proxy_core::config::AdminConfig {
            enabled: true,
            bind_address: "127.0.0.1:0".to_string(),
            base_url: base_url.to_string(),
            tls: acme_proxy_core::config::AdminTlsConfig {
                enabled: true,
                cert_path: dir.join("admin.pem").display().to_string(),
                key_path: dir.join("admin.key").display().to_string(),
                handshake_timeout: acme_proxy_core::config::ConfigDuration::from_millis(5_000),
                acme: Default::default(),
            },
            ..acme_proxy_core::config::AdminConfig::default()
        }
    }

    /// Two ways for the admin listener to want no acceptor, and neither may
    /// touch the disk: the panel off entirely, or the panel on in cleartext.
    #[test]
    fn the_admin_acceptor_is_absent_when_the_panel_or_its_tls_is_off() {
        for (panel, tls) in [(false, true), (true, false), (false, false)] {
            let dir = TempDir::new("tls-admin");
            let mut cfg = admin_config(&dir, "https://localhost:3001");
            cfg.enabled = panel;
            cfg.tls.enabled = tls;

            assert!(
                admin_from_config(&cfg).unwrap().is_none(),
                "enabled={panel} tls={tls} must build no acceptor"
            );
            assert!(!Path::new(&cfg.tls.cert_path).exists());
            assert!(!Path::new(&cfg.tls.key_path).exists());
        }
    }

    /// The admin listener provisions and reloads exactly as the ACME one does,
    /// and takes its name from `admin.base_url` rather than `server.base_url`.
    #[test]
    fn the_admin_certificate_is_generated_reloaded_and_names_its_own_host() {
        use x509_parser::prelude::*;

        let dir = TempDir::new("tls-admin");
        let cfg = admin_config(&dir, "https://panel.example.test:3001");

        assert!(admin_from_config(&cfg).unwrap().is_some());
        let generated = fs::read(&cfg.tls.cert_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg.tls.key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the generated key was {mode:o}");
        }

        // Reload rather than mint a second identity.
        assert!(admin_from_config(&cfg).unwrap().is_some());
        assert_eq!(fs::read(&cfg.tls.cert_path).unwrap(), generated);

        let chain = pemfile::read_certificates(Path::new(&cfg.tls.cert_path)).unwrap();
        let (_, certificate) = X509Certificate::from_der(&chain[0]).unwrap();
        let names: Vec<_> = certificate
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .map(|name| format!("{name:?}"))
            .collect();
        assert!(names[0].contains("panel.example.test"), "{names:?}");
    }

    /// A mismatched pair fails at startup here too, naming both files.
    #[test]
    fn a_mismatched_admin_pair_is_a_startup_error() {
        let acme_dir = TempDir::new("tls-acme");
        let admin_dir = TempDir::new("tls-admin");

        // Generate two independent identities, then cross them.
        let acme = tls_config(&acme_dir, "https://localhost:3000");
        from_config(&acme).unwrap();
        let cfg = admin_config(&admin_dir, "https://localhost:3001");
        admin_from_config(&cfg).unwrap();

        let crossed = acme_proxy_core::config::AdminConfig {
            tls: acme_proxy_core::config::AdminTlsConfig {
                key_path: acme.tls.key_path.clone(),
                ..cfg.tls.clone()
            },
            ..cfg
        };
        let error = startup_error(admin_from_config(&crossed));
        assert!(
            error.contains("not a usable certificate/key pair"),
            "got: {error}"
        );
    }

    /// The two listeners keep separate certificates: provisioning one must not
    /// write, read or overwrite the other's files.
    #[test]
    fn the_two_listeners_provision_independent_certificates() {
        let dir = TempDir::new("tls-both");
        let acme = ServerConfig {
            bind_address: "127.0.0.1:0".to_string(),
            base_url: "https://acme.example.test".to_string(),
            tls: TlsConfig {
                enabled: true,
                cert_path: dir.join("server.pem").display().to_string(),
                key_path: dir.join("server.key").display().to_string(),
                handshake_timeout: acme_proxy_core::config::ConfigDuration::from_millis(5_000),
                acme: Default::default(),
            },
            ..ServerConfig::default()
        };
        let admin = admin_config(&dir, "https://panel.example.test");

        from_config(&acme).unwrap();
        admin_from_config(&admin).unwrap();

        assert_ne!(
            fs::read(&acme.tls.cert_path).unwrap(),
            fs::read(&admin.tls.cert_path).unwrap(),
            "the two listeners answer to different names and must not share a certificate"
        );
    }

    /// The default is off, and off must mean *nothing happens*: no file read, no
    /// certificate generated where one was not asked for.
    #[test]
    fn disabled_builds_nothing_and_touches_no_disk() {
        let dir = TempDir::new("tls");
        let mut cfg = tls_config(&dir, "http://localhost:3000");
        cfg.tls.enabled = false;

        assert!(from_config(&cfg).unwrap().is_none());
        assert!(!Path::new(&cfg.tls.cert_path).exists());
        assert!(!Path::new(&cfg.tls.key_path).exists());
    }

    /// First run provisions both files; the second reuses them rather than
    /// minting a new identity on every restart.
    #[test]
    fn a_missing_certificate_is_generated_then_reloaded() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://localhost:3000");

        assert!(from_config(&cfg).unwrap().is_some());
        let generated = fs::read(&cfg.tls.cert_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg.tls.key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the generated key was {mode:o}");
        }

        assert!(from_config(&cfg).unwrap().is_some());
        assert_eq!(fs::read(&cfg.tls.cert_path).unwrap(), generated);
    }

    /// The generated certificate is for the host of `base_url` — the only name a
    /// client will present in SNI.
    #[test]
    fn the_generated_certificate_names_the_base_url_host() {
        use x509_parser::prelude::*;

        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://acme.example.test:8443");
        from_config(&cfg).unwrap();

        let chain = pemfile::read_certificates(Path::new(&cfg.tls.cert_path)).unwrap();
        let (_, certificate) = X509Certificate::from_der(&chain[0]).unwrap();
        let names: Vec<_> = certificate
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .map(|name| format!("{name:?}"))
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].contains("acme.example.test"), "{names:?}");
        // The port is not part of the name.
        assert!(!names[0].contains("8443"), "{names:?}");
    }

    /// A base URL on an IP address must yield an `iPAddress` SAN: no client
    /// honours an IP written into a `dNSName`.
    #[test]
    fn an_ip_base_url_yields_an_ip_san() {
        use x509_parser::prelude::*;

        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://127.0.0.1:3000");
        from_config(&cfg).unwrap();

        let chain = pemfile::read_certificates(Path::new(&cfg.tls.cert_path)).unwrap();
        let (_, certificate) = X509Certificate::from_der(&chain[0]).unwrap();
        let general_names = certificate.subject_alternative_name().unwrap().unwrap();
        assert!(
            general_names
                .value
                .general_names
                .iter()
                .any(|name| matches!(name, GeneralName::IPAddress(_))),
            "{:?}",
            general_names.value.general_names
        );
    }

    /// The CSR carries the names and the key the SPKI says, and the SPKI is
    /// the one a certificate for that key would carry. The names are the SANs
    /// and nothing else: no subject CommonName, which a CA would count among
    /// the names to certify (#72: rcgen's placeholder subject).
    #[test]
    fn a_listener_csr_names_its_key_and_its_identifiers() {
        use x509_parser::extensions::GeneralName;
        use x509_parser::prelude::*;

        let key = generate_listener_key().unwrap();
        let names = vec!["a.example.test".to_string(), "b.example.test".to_string()];
        let (csr, spki) = listener_csr(&key, &names).unwrap();
        assert_eq!(spki, key_spki(&key).unwrap());
        assert!(key_spki("not a key").is_err());

        let (_, parsed) = X509CertificationRequest::from_der(&csr).unwrap();
        let info = &parsed.certification_request_info;
        assert_eq!(info.subject.iter().count(), 0, "subject: {}", info.subject);
        let sans: Vec<String> = parsed
            .requested_extensions()
            .into_iter()
            .flatten()
            .filter_map(|extension| match extension {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .flat_map(|san| san.general_names.iter())
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => Some((*name).to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(sans, names);
    }

    /// What the listener serves, read from disk: nothing for a missing file,
    /// the SANs and SPKI of a real one, an error for one without a
    /// certificate.
    #[test]
    fn the_served_certificate_is_read_from_its_file() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://Acme.Example.test");
        let path = Path::new(&cfg.tls.cert_path);
        assert_eq!(served_certificate(path).unwrap(), None);

        from_config(&cfg).unwrap();
        let served = served_certificate(path).unwrap().unwrap();
        assert_eq!(served.names, vec!["acme.example.test"]);
        assert!(served.not_after > served.not_before);
        let key = fs::read_to_string(&cfg.tls.key_path).unwrap();
        assert_eq!(served.spki, key_spki(&key).unwrap());

        fs::write(path, "no certificate here\n").unwrap();
        assert!(served_certificate(path).is_err());
        assert!(inspect_leaf(b"not DER").is_err());
    }

    /// A certificate with only an IP SAN has no DNS names to compare.
    #[test]
    fn an_ip_only_certificate_names_no_dns_name() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://127.0.0.1:3000");
        from_config(&cfg).unwrap();
        let served = served_certificate(Path::new(&cfg.tls.cert_path))
            .unwrap()
            .unwrap();
        assert!(served.names.is_empty());
    }

    /// A certificate with no SAN extension at all names nothing either.
    #[test]
    fn a_certificate_without_a_san_names_no_dns_name() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(inspect_leaf(cert.der()).unwrap().names.is_empty());
    }

    #[test]
    fn a_base_url_without_a_host_is_a_startup_error() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "not-a-url");

        let error = startup_error(from_config(&cfg));
        assert!(error.contains("server.base_url"), "{error}");
    }

    /// A certificate and a key that do not go together are caught at startup,
    /// not on the first handshake.
    #[test]
    fn a_mismatched_pair_is_a_startup_error() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://localhost:3000");

        let (cert_pem, _) = generate_self_signed("https://localhost").unwrap();
        let (_, key_pem) = generate_self_signed("https://localhost").unwrap();
        fs::write(&cfg.tls.cert_path, cert_pem).unwrap();
        fs::write(&cfg.tls.key_path, key_pem).unwrap();

        let error = startup_error(from_config(&cfg));
        assert!(
            error.contains("not a usable certificate/key pair"),
            "{error}"
        );
    }

    /// A process killed between writing a renewed certificate and renaming
    /// its key: the next start finishes the rename instead of refusing the
    /// pair.
    #[test]
    fn an_install_cut_short_is_finished_at_startup() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://localhost:3000");
        let pending = pending_key_path(Path::new(&cfg.tls.key_path));

        let (renewed_cert, renewed_key) = generate_self_signed("https://localhost").unwrap();
        let (_, old_key) = generate_self_signed("https://localhost").unwrap();
        fs::write(&cfg.tls.cert_path, &renewed_cert).unwrap();
        fs::write(&cfg.tls.key_path, old_key).unwrap();
        fs::write(&pending, &renewed_key).unwrap();

        assert!(from_config(&cfg).unwrap().is_some());
        assert_eq!(fs::read_to_string(&cfg.tls.key_path).unwrap(), renewed_key);
        assert!(!pending.exists());
    }

    /// A pending key that the certificate does not certify is an order still
    /// in flight: it is left where it is, and the pair on disk is what loads.
    #[test]
    fn a_pending_key_for_another_certificate_is_left_alone() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://localhost:3000");
        let pending = pending_key_path(Path::new(&cfg.tls.key_path));

        from_config(&cfg).unwrap();
        let served_key = fs::read_to_string(&cfg.tls.key_path).unwrap();
        let in_flight = generate_listener_key().unwrap();
        fs::write(&pending, &in_flight).unwrap();

        assert!(from_config(&cfg).unwrap().is_some());
        assert_eq!(fs::read_to_string(&cfg.tls.key_path).unwrap(), served_key);
        assert_eq!(fs::read_to_string(&pending).unwrap(), in_flight);

        // Nor does one that does not parse stop a start.
        fs::write(&pending, "not a key\n").unwrap();
        assert!(from_config(&cfg).unwrap().is_some());
        assert!(pending.exists());
    }

    #[test]
    fn a_certificate_file_without_a_certificate_is_a_startup_error() {
        let dir = TempDir::new("tls");
        let cfg = tls_config(&dir, "https://localhost:3000");

        let (_, key_pem) = generate_self_signed("https://localhost").unwrap();
        fs::write(&cfg.tls.cert_path, "nothing useful here\n").unwrap();
        fs::write(&cfg.tls.key_path, key_pem).unwrap();

        let error = startup_error(from_config(&cfg));
        assert!(error.contains("no CERTIFICATE block"), "{error}");
    }
}
