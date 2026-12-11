//! `[signer]` and everything under it: the three backends, the local CA's key
//! sources, and the relaying backend's upstream.
//!
//! Re-exported flat from [`super`], so nothing outside this directory names
//! the submodule.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::ConfigDuration;

use super::string_list;

/// Certificate-issuance signer configuration.
///
/// All three backends' tables are always present, whichever `backend` names —
/// the unselected ones are simply never read, exactly as `local_ca`'s keys
/// have always been parsed even when unused.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SignerConfig {
    pub backend: String,
    pub local_ca: LocalCaConfig,
    pub relay: RelayConfig,
    pub custom: CustomSignerConfig,
}

impl Default for SignerConfig {
    fn default() -> Self {
        Self {
            backend: "local_ca".to_string(),
            local_ca: LocalCaConfig::default(),
            relay: RelayConfig::default(),
            custom: CustomSignerConfig::default(),
        }
    }
}
/// Configuration for the `custom` signer backend: issuance/revocation
/// delegated to an external script (see `signer::custom`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CustomSignerConfig {
    pub script_path: String,
    pub timeout: ConfigDuration,
    #[serde(deserialize_with = "string_list")]
    pub args: Vec<String>,
    /// Whether the script answers the `crl` hook (`GET /crl`). Off by
    /// default: an unset script has nothing useful to say here, and the
    /// trait's own default (`None`, "no CRL of my own to publish") already
    /// covers that — same reasoning as `supports_renewal_info` below.
    pub supports_crl: bool,
    /// Whether the script answers the `renewal_info` hook (RFC 9773). Off by
    /// default: the trait's own default (`Ok(None)`, "no opinion") already
    /// falls back to this server's local ARI estimate, which is normal and
    /// expected for a backend with nothing better to say.
    pub supports_renewal_info: bool,
}

impl Default for CustomSignerConfig {
    fn default() -> Self {
        Self {
            script_path: String::new(),
            timeout: ConfigDuration::from_millis(5000),
            args: Vec::new(),
            supports_crl: false,
            supports_renewal_info: false,
        }
    }
}
/// Configuration for the `relay` signer backend: this server relaying
/// issuance to a real upstream ACME server, of which it becomes a client.
///
/// The upstream account itself is provisioned once — either via `eab` below,
/// or out of band via `acme-proxy upstream register` — and only the account
/// key and the `kid` registration yields persist afterwards; see
/// [`RelayEabConfig`].
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
    /// The upstream ACME server's directory URL.
    pub directory_url: String,
    /// This proxy's own account key at the upstream, generated (P-256) if the
    /// file is absent. The `kid` the upstream assigns is stored beside it, in
    /// the same path with its extension replaced by `.kid`.
    pub account_key_path: String,
    /// Optional contacts sent with `newAccount`.
    #[serde(deserialize_with = "string_list")]
    pub contact: Vec<String>,
    /// How this proxy satisfies the upstream's own domain-control checks:
    /// `bypass` (the upstream validates nothing — a private CA, or another
    /// acme-proxy with `challenge.bypass`) or `dns01` (publish the TXT record
    /// the upstream asks for, which is what a public CA requires).
    pub challenge_strategy: String,
    /// How often to poll an upstream order/authorization while it resolves.
    pub poll_interval: ConfigDuration,
    /// Total budget for one upstream issuance, after which the local order is
    /// marked `invalid` rather than left processing forever.
    pub poll_timeout: ConfigDuration,
    /// The ACME profile (draft-ietf-acme-profiles) every upstream order asks
    /// for, whatever a client named. Empty (the default) relays the upstream's
    /// own profiles to clients and passes each client's choice through.
    ///
    /// Forcing is a relay-only key: a `local_ca` operator writes the profile
    /// list, so restricting that list is how it forces one, while a relay's
    /// list belongs to the upstream.
    pub profile: String,
    /// The lifetime every upstream order asks for, as RFC 8555 §7.4's
    /// `notAfter` (now plus this), whatever a client asked for. A client's
    /// earlier `notAfter` is sent instead: a client can shorten a certificate,
    /// never extend it. `"0s"` (the default) sends no `notAfter`, and the
    /// upstream decides.
    ///
    /// How an upstream without a short-lived profile, such as Google Trust
    /// Services, is asked for one. Opt-in, because an upstream that does not
    /// honour the field (Let's Encrypt) refuses every order carrying it.
    pub leaf_validity: ConfigDuration,
    pub dns01: Dns01Config,
    pub eab: RelayEabConfig,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            directory_url: String::new(),
            account_key_path: "upstream_account.key".to_string(),
            contact: Vec::new(),
            challenge_strategy: "bypass".to_string(),
            poll_interval: ConfigDuration::from_millis(2000),
            poll_timeout: ConfigDuration::from_secs(300),
            profile: String::new(),
            leaf_validity: ConfigDuration::ZERO,
            dns01: Dns01Config::default(),
            eab: RelayEabConfig::default(),
        }
    }
}
/// This proxy's own upstream External Account Binding credential (RFC 8555
/// §7.3.4), as an alternative to `acme-proxy upstream register --eab-kid
/// <kid>`.
///
/// Both are the *same* one-shot credential: it authorizes exactly one
/// `newAccount` call and is useless afterwards — registration itself only
/// ever runs once, guarded by the `.kid` sidecar next to `account_key_path`
/// (see [`RelayConfig`]). Putting it here trades away the property that
/// made `acme-proxy upstream register` the only path (a bootstrap secret
/// living in configuration for the life of the server) for the convenience
/// of not needing a separate imperative step — useful when `config.toml` is
/// already populated by a secrets manager or a templated deployment. Once
/// registration succeeds, `serve` logs a
/// `signer_relay_eab_secret_in_config` warning on **every** startup for
/// as long as `hmac_key` stays non-empty, the same "stays visible for as long
/// as it lasts" treatment `challenge.bypass` and
/// `filter.netbox.insecure_skip_verify` get — the fix is to blank it out
/// (`acme-proxy upstream show` confirms the `kid` is already stored).
///
/// Leaving both fields empty (the default) is unchanged from before this
/// existed: `serve` then requires `acme-proxy upstream register` if the
/// upstream demands EAB.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RelayEabConfig {
    /// The EAB key id the upstream's operator issued. Empty means "no
    /// config-file credential".
    pub kid: String,
    /// SENSITIVE — prefer the environment variable to a file on disk, like
    /// every other secret in this file. Base64: url-safe, unpadded url-safe,
    /// or standard (the same three forms `acme-proxy upstream register`
    /// accepts) — a value that decodes as none of them is a startup error.
    pub hmac_key: String,
}
/// Which DNS provider the `dns01` challenge strategy writes through.
///
/// `provider` names which one of the sections below is read; the others are
/// parsed and ignored, exactly as `[signer.relay]` is read only under the
/// `relay` backend. `signer::relay::dns01` is where each provider's behaviour
/// and its traps are described.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Dns01Config {
    /// `rfc2136` (the default), `script`, `cloudflare`, `route53`, `google`,
    /// `digitalocean`, `linode`, `dnsimple` or `ovh`.
    pub provider: String,
    /// DNS alias mode: a domain, e.g. `acme-alias.net.`, under which every
    /// challenge record is published as `_acme-challenge.<alias>` instead of
    /// `_acme-challenge.<identifier>`. The operator CNAMEs each
    /// `_acme-challenge.<identifier>` there; the CA follows the CNAME. Empty
    /// (the default) publishes at the identifier's own name. Must lie inside
    /// the provider's own `zone` (the `script` provider has none to check).
    pub challenge_alias: String,
    pub rfc2136: Rfc2136Config,
    pub script: ScriptDnsConfig,
    pub cloudflare: CloudflareConfig,
    pub route53: Route53Config,
    pub google: GoogleDnsConfig,
    pub digitalocean: DigitalOceanConfig,
    pub linode: LinodeConfig,
    pub dnsimple: DnsimpleConfig,
    pub ovh: OvhConfig,
    pub propagation: Dns01PropagationConfig,
}

impl Default for Dns01Config {
    fn default() -> Self {
        Self {
            provider: "rfc2136".to_string(),
            challenge_alias: String::new(),
            rfc2136: Rfc2136Config::default(),
            script: ScriptDnsConfig::default(),
            cloudflare: CloudflareConfig::default(),
            route53: Route53Config::default(),
            google: GoogleDnsConfig::default(),
            digitalocean: DigitalOceanConfig::default(),
            linode: LinodeConfig::default(),
            dnsimple: DnsimpleConfig::default(),
            ovh: OvhConfig::default(),
            propagation: Dns01PropagationConfig::default(),
        }
    }
}
/// What the `dns01` strategy waits for between publishing a record and asking
/// the upstream to validate it.
///
/// Validated (against `poll_timeout`, the attempt's whole budget) in
/// `RelaySigner::from_config`, and only when `dns01` is the strategy in force.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Dns01PropagationConfig {
    /// `none` (trigger right after the update) or `delay`.
    pub mode: String,
    /// Under `delay`: how long between the update and the trigger. Ignored
    /// under `none`.
    pub delay: ConfigDuration,
}

impl Default for Dns01PropagationConfig {
    fn default() -> Self {
        Self {
            mode: "none".to_string(),
            delay: ConfigDuration::from_secs(30),
        }
    }
}
/// RFC 2136 dynamic DNS update, authenticated with TSIG.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Rfc2136Config {
    /// `host:port` of the authoritative server accepting the update.
    pub server: String,
    /// The zone to update, e.g. `example.org.`.
    pub zone: String,
    pub tsig_key_name: String,
    /// Base64 TSIG secret. Unlike the EAB secret this *is* long-lived — every
    /// update needs it — so it legitimately lives in configuration; prefer the
    /// environment variable, or `tsig_key_secret_file`, which wins when set.
    pub tsig_key_secret: String,
    pub tsig_key_secret_file: String,
    pub tsig_algorithm: String,
}
/// The `script` DNS provider: an operator script publishes and retracts the
/// record, under the same contract as every other hook (`script_hook`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScriptDnsConfig {
    pub script_path: String,
    #[serde(deserialize_with = "string_list")]
    pub args: Vec<String>,
    /// Budget for one run; must be shorter than `signer.relay.poll_timeout`.
    pub timeout: ConfigDuration,
}

impl Default for ScriptDnsConfig {
    fn default() -> Self {
        Self {
            script_path: String::new(),
            args: Vec::new(),
            timeout: ConfigDuration::from_secs(30),
        }
    }
}
/// Cloudflare's DNS API, for a zone on Cloudflare's own nameservers.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CloudflareConfig {
    /// SENSITIVE — a scoped API token with `Zone / DNS / Edit` on `zone`, never
    /// the legacy global API key. `api_token_file` wins when set.
    pub api_token: String,
    pub api_token_file: String,
    /// The zone's apex, e.g. `example.com` (a trailing dot is accepted).
    pub zone: String,
    /// The zone's 32-hex-digit identifier, from the dashboard's overview page.
    pub zone_id: String,
}
/// Amazon Route 53, signed with an IAM access key (SigV4).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Route53Config {
    pub access_key_id: String,
    /// SENSITIVE. `secret_access_key_file` wins when set.
    pub secret_access_key: String,
    pub secret_access_key_file: String,
    /// The hosted zone's id, e.g. `Z0123456789ABC` (a `/hostedzone/` prefix is
    /// accepted).
    pub hosted_zone_id: String,
    pub zone: String,
}
/// Google Cloud DNS, authenticated as a service account.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct GoogleDnsConfig {
    /// SENSITIVE file — the service account's JSON key, as the console
    /// downloads it.
    pub credentials_file: String,
    pub project: String,
    /// The managed zone's *name* in Cloud DNS (not its DNS name).
    pub managed_zone: String,
    pub zone: String,
}
/// DigitalOcean's domains API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DigitalOceanConfig {
    /// SENSITIVE. `api_token_file` wins when set.
    pub api_token: String,
    pub api_token_file: String,
    pub zone: String,
}
/// Linode's (Akamai Cloud's) domains API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LinodeConfig {
    /// SENSITIVE. `api_token_file` wins when set.
    pub api_token: String,
    pub api_token_file: String,
    /// The domain's numeric id, from `linode-cli domains list`.
    pub domain_id: String,
    pub zone: String,
}
/// DNSimple's v2 API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsimpleConfig {
    /// SENSITIVE — an account token. `api_token_file` wins when set.
    pub api_token: String,
    pub api_token_file: String,
    /// The numeric account id the zone belongs to.
    pub account_id: String,
    pub zone: String,
}
/// OVHcloud's API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OvhConfig {
    /// `ovh-eu`, `ovh-ca` or `ovh-us`.
    pub endpoint: String,
    pub application_key: String,
    /// SENSITIVE. `application_secret_file` wins when set.
    pub application_secret: String,
    pub application_secret_file: String,
    /// SENSITIVE. `consumer_key_file` wins when set.
    pub consumer_key: String,
    pub consumer_key_file: String,
    pub zone: String,
}
/// Configuration for the persistent local-CA signer backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LocalCaConfig {
    pub cert_path: String,
    pub key_path: String,
    pub key_type: String,
    pub leaf_validity: ConfigDuration,
    pub crl_path: String,
    /// Where a relying party can fetch the CRL, written into every issued leaf
    /// as `cRLDistributionPoints` (RFC 5280 §4.2.1.13). Empty (the default)
    /// emits no extension at all.
    ///
    /// Not derived from `server.base_url`: the value is frozen into every
    /// certificate signed while it is set, so a `base_url` change or an endpoint
    /// rename would silently break certificates already issued — and the
    /// per-endpoint `/crl` sits behind that endpoint's filter chain, which an
    /// address-based policy will refuse to a relying party. Several entries
    /// mean one CRL reachable at several places, not several CRLs.
    ///
    /// Validated (and encoded) in `LocalCa::load_or_generate`, not here.
    #[serde(deserialize_with = "string_list")]
    pub crl_distribution_points: Vec<String>,
    /// Where a relying party can fetch this CA's own certificate, written into
    /// every issued leaf as `authorityInfoAccess` / `caIssuers` (RFC 5280
    /// §4.2.2.1). Empty (the default) emits no extension at all. Same
    /// "operator names it, nothing derives it" reasoning as
    /// `crl_distribution_points` above.
    #[serde(deserialize_with = "string_list")]
    pub ca_issuer_urls: Vec<String>,
    /// Overrides for the autogenerated CA's own X.509 Subject. Read only
    /// when the CA is generated (no existing `cert_path`/`key_path`) — an
    /// already-on-disk CA's Subject is whatever it already has, re-signing
    /// nothing.
    pub subject: LocalCaSubjectConfig,
    /// Where the issuing private key lives: `"file"` (the default, and the
    /// only behaviour that existed before this key) or `"pkcs11"`.
    ///
    /// A selector string rather than a `pkcs11.enabled` flag, matching
    /// `signer.backend` and `signer.relay.challenge_strategy`: it makes
    /// "both configured" unrepresentable instead of a precedence rule.
    pub key_source: String,
    /// The token to sign with when `key_source = "pkcs11"`. Ignored
    /// otherwise — `Config` cannot tell an unset table from a defaulted one,
    /// so validation lives in `LocalCa::load_or_generate`, where the selector
    /// that makes these fields required is also in scope.
    pub pkcs11: Pkcs11Config,
    /// The ACME profiles (draft-ietf-acme-profiles) this CA offers, by name.
    /// Empty (the default) offers none: the directory lists no `profiles` and
    /// every leaf gets [`leaf_validity`](Self::leaf_validity).
    ///
    /// A map keyed by an operator-chosen name, so the name is validated like
    /// every such key (`config::validate_key_names`), in `LocalCa`'s
    /// constructor along with each profile's lifetime.
    pub profiles: BTreeMap<String, LocalCaProfileConfig>,
    /// The profile an order that names none is issued under. Empty (the
    /// default) issues such an order under [`leaf_validity`](Self::leaf_validity)
    /// and records no profile on it.
    pub default_profile: String,
}

/// One ACME profile a `local_ca` offers (`[signer.local_ca.profiles.<name>]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LocalCaProfileConfig {
    /// What the directory's `meta.profiles` says about it: free text for the
    /// client's operator, per the draft.
    pub description: String,
    /// The lifetime of a leaf issued under this profile, in place of the
    /// CA's own `leaf_validity`. Bounded the same way.
    pub leaf_validity: ConfigDuration,
}

impl Default for LocalCaProfileConfig {
    fn default() -> Self {
        Self {
            description: String::new(),
            leaf_validity: ConfigDuration::from_days(90),
        }
    }
}

impl Default for LocalCaConfig {
    fn default() -> Self {
        Self {
            cert_path: "ca.pem".to_string(),
            key_path: "ca.key".to_string(),
            key_type: "ecdsa-p256".to_string(),
            leaf_validity: ConfigDuration::from_days(90),
            crl_path: "ca.crl".to_string(),
            crl_distribution_points: Vec::new(),
            ca_issuer_urls: Vec::new(),
            subject: LocalCaSubjectConfig::default(),
            key_source: "file".to_string(),
            pkcs11: Pkcs11Config::default(),
            profiles: BTreeMap::new(),
            default_profile: String::new(),
        }
    }
}
/// A PKCS#11 token holding the local CA's issuing key
/// (`signer.local_ca.key_source = "pkcs11"`, requires `--features hsm`).
///
/// The private key never leaves the token: this server sends it the bytes to
/// be signed and gets a signature back. Consequently the CA is **never
/// generated** in this mode — `cert_path` must already hold a certificate for
/// the token's key, and `key_path` is not read or written at all.
/// Every field defaults to "unset" — unlike its neighbours, none of these has
/// a useful compiled-in value, so the `Default` is derived rather than written
/// out. Which of them are *required* depends on `key_source`, and is checked in
/// `LocalCa::load_or_generate` where that selector is in scope.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Pkcs11Config {
    /// The PKCS#11 module to `dlopen`, e.g. `/usr/lib/softhsm/libsofthsm2.so`
    /// or `/usr/lib/libykcs11.so`. Required once `key_source = "pkcs11"`.
    pub module_path: String,
    /// The token to use, by its label. Preferred over `slot_id`, which is not
    /// stable across reboots or re-plugs on most drivers.
    pub token_label: String,
    /// The slot to use, when the token carries no usable label. Consulted
    /// only if `token_label` is empty.
    pub slot_id: Option<u64>,
    /// `CKA_LABEL` of the private key. Required once `key_source = "pkcs11"`.
    /// Note that on a YubiKey the labels are fixed by `libykcs11` (slot 9c is
    /// `"Private key for Digital Signature"`), so this is looked up, not
    /// chosen.
    pub key_label: String,
    /// `CKA_ID` as hex, to disambiguate a token carrying several keys under
    /// one label. Optional; empty means "match on the label alone".
    pub key_id: String,
    /// The user PIN. **Secret** — prefer `pin_file`, or the
    /// `ACME_PROXY_SIGNER__LOCAL_CA__PKCS11__PIN` environment variable, over
    /// writing it here.
    pub pin: String,
    /// A file holding the user PIN, trailing whitespace trimmed. Wins over
    /// `pin` when both are set.
    pub pin_file: String,
}
/// Overrides for the autogenerated Local CA's X.509 Subject (Distinguished
/// Name). Every field is optional and, when unset (or set to an empty
/// string — the `config` crate cannot tell an env var explicitly set empty
/// from one that's absent), is simply omitted from the Subject — except
/// `common_name`, which falls back to `"acme-proxy local CA"` so the CA
/// always carries one.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LocalCaSubjectConfig {
    pub common_name: Option<String>,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    pub country: Option<String>,
    pub state: Option<String>,
    pub locality: Option<String>,
}
