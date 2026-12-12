//! Publishing the `_acme-challenge` TXT record the *upstream* CA asks for.
//!
//! ## Why this exists at all
//!
//! Everywhere else in this codebase DNS is read-only: the `dns-01` validator
//! looks a TXT record up to check a client's claim. This module writes one,
//! and it is the only part of the server that does.
//!
//! The reason is the asymmetry at the heart of the proxy. When the upstream is
//! a real CA, it issues its own `dns-01` challenge, and the key authorization
//! it expects is computed from **this proxy's** account thumbprint at that
//! upstream — not the end client's. The two are different accounts on
//! different servers, so the original client *cannot* answer it even in
//! principle: only this server knows the right value. That is what makes the
//! relay a second, independent proof of domain control rather than a
//! pass-through, and why it needs the ability to write DNS.
//!
//! ## Providers
//!
//! Writing a record is the one part of this a CA does not standardise, so it is
//! a trait ([`DnsUpdater`]) with one implementation per way of writing. The set
//! is certbot's DNS plugins, minus the regional and niche ones:
//!
//! - `rfc2136` — a TSIG-signed DNS update to any authoritative server that
//!   implements RFC 2136. The default, and the one tied to no vendor.
//! - `script` — an operator script, under the [`acme_proxy_core::script_hook`]
//!   contract: certbot's `--manual-auth-hook`, and the answer for every DNS
//!   host without a provider here.
//! - `cloudflare`, `digitalocean`, `linode`, `dnsimple`, `ovh` — HTTP APIs that
//!   name each record by an id: publish is one `POST`, retraction lists the
//!   name's TXT records and deletes the ones holding this value.
//! - `route53`, `google` — HTTP APIs whose unit is the whole record *set*: a
//!   change names the exact set it replaces, so it is a compare-and-swap, and
//!   a concurrent writer's value is never lost — the change fails and is
//!   re-read instead.
//!
//! A provider is chosen by `signer.relay.dns01.provider` in [`build`], and the
//! orchestration in `super::flow` publishes and retracts through the trait
//! alone.
//!
//! ## What every provider owes the relay
//!
//! - **Append and retract by value.** Several live challenges share one name (a
//!   wildcard and its base, two orders for one name, every order under alias
//!   mode), so a name is never this server's to clear.
//! - **Configured, never discovered.** The zone and the provider's own ids are
//!   configuration; building a provider contacts nothing. A zone looked up by
//!   name would make an unreachable API a startup failure, and a zone renamed
//!   under a running server something this server guesses at.
//! - **A name outside the configured zone is refused before any request**,
//!   through [`check_in_zone`] — which is also the startup check on
//!   `challenge_alias`, so the two cannot disagree.
//! - **No secret in an error, a log line or a `Debug` rendering.** The HTTP
//!   providers hold credentials in [`api::Secret`] and never put one in a URL.
//!
//! ## The record's content is not defined here
//!
//! [`acme_proxy_net::challenge::dns_01`] owns both the record name and the
//! digest, and `super::flow` calls into it. Restating either would risk the
//! publisher and the validator drifting into a record this server accepts but
//! a real CA rejects.
//!
//! ## Alias mode
//!
//! With `challenge_alias` set, every record goes to `_acme-challenge.<alias>`
//! and the operator CNAMEs each `_acme-challenge.<identifier>` there, so one
//! credential over one zone serves names in any number of zones. The alias is
//! configured, never discovered by following the CNAME: this server's resolver
//! need not see what the CA sees (split horizon, an internal recursor), and
//! publishing at the wrong name makes the upstream authorization `invalid` for
//! good.

pub(crate) mod api;
mod cloudflare;
mod digitalocean;
mod dnsimple;
mod google;
mod linode;
mod ovh;
pub mod rfc2136;
mod route53;
mod script;
#[cfg(test)]
mod stub;

pub use rfc2136::Rfc2136Updater;

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_proto::rr::Name;

use acme_proxy_core::config::Dns01Config;
use acme_proxy_net::http_client::Outbound;

/// Publishes and retracts the TXT records an upstream `dns-01` challenge needs.
///
/// A trait rather than a concrete type so the orchestration in `super::flow`
/// can be tested against a stub, and so a provider slots in without touching
/// the relay.
#[async_trait]
pub trait DnsUpdater: Send + Sync {
    /// The provider's name as `signer.relay.dns01.provider` spells it, for the
    /// `provider` field of every log line about its records.
    fn provider(&self) -> &'static str;

    /// Publishes a TXT record at `name` (absolute, with its trailing dot)
    /// holding `value`.
    ///
    /// Additive: an order for `example.com` and `*.example.com` produces two
    /// authorizations whose records live at the same name with different
    /// values, and both must be present at once. Publishing a value that is
    /// already there succeeds.
    async fn upsert_txt(&self, name: &str, value: &str) -> Result<(), String>;

    /// Retracts a previously published record: only `value`, so any other value
    /// at `name` — another authorization's, or another order's for the same
    /// name — survives. Retracting a value that is not there is not an error.
    ///
    /// By value means the same value published twice is retracted by either.
    /// That is the case for two attempts at one upstream authorization (same
    /// token, same account), which `super::flow` orders: an attempt waits for
    /// the retractions a dropped one left running. It is also the case when an
    /// upstream hands one pending authorization to two concurrent orders, which
    /// nothing here can order: the first order's cleanup may remove the
    /// record the second is still waiting on, and that order then fails its
    /// validation.
    ///
    /// Best-effort: the relay logs a failure and carries on, because a leftover
    /// challenge record is untidy rather than harmful.
    async fn delete_txt(&self, name: &str, value: &str) -> Result<(), String>;

    /// Waits until the provider reports the change publishing `value` at
    /// `name` as applied on its nameservers.
    ///
    /// Only the providers whose API says so (`route53`'s `INSYNC`, `google`'s
    /// `done`) override it; for the rest an accepted write is all there is to
    /// know, and `signer.relay.dns01.propagation` covers the gap. A pair this
    /// provider holds no change for — published by an earlier attempt, say —
    /// is `Ok`: there is nothing left to wait on that this process can see.
    async fn await_applied(&self, _name: &str, _value: &str) -> Result<(), String> {
        Ok(())
    }
}

/// How the providers that wait for a change to apply poll for it: the relay's
/// own `poll_interval`, bounded by its `poll_timeout`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Settle {
    pub(crate) interval: Duration,
    pub(crate) timeout: Duration,
}

/// The changes a provider submitted and has not yet seen applied, by
/// `(name, value)`, each with when it was submitted: what `route53` and
/// `google` keep between `upsert_txt` and `await_applied`.
#[derive(Debug, Default)]
pub(crate) struct PendingChanges(
    std::sync::Mutex<std::collections::HashMap<(String, String), (String, Instant)>>,
);

impl PendingChanges {
    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(String, String), (String, Instant)>>
    {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The change `id` publishing `value` at `fqdn`, submitted now.
    pub(crate) fn submitted(&self, fqdn: &str, value: &str, id: String) {
        self.lock()
            .insert((fqdn.to_string(), value.to_string()), (id, Instant::now()));
    }

    /// Whether no change is held.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// The change publishing `value` at `fqdn`, and when it was submitted, now
    /// no longer held: awaited, or retracted with its record (so a change
    /// never awaited is not kept for the process's life).
    pub(crate) fn take(&self, fqdn: &str, value: &str) -> Option<(String, Instant)> {
        self.lock().remove(&(fqdn.to_string(), value.to_string()))
    }
}

/// Polls the change `id` until `applied` answers `true`, every
/// `settle.interval`, until `settle.timeout` after it was `submitted`.
///
/// From the submission rather than from this call: the relay awaits a
/// batch's changes one after another, all submitted together, so the batch
/// waits at most one `poll_timeout`, not one per record.
pub(crate) async fn await_change<F, Fut>(
    settle: Settle,
    submitted: Instant,
    provider: &'static str,
    fqdn: &str,
    id: &str,
    pending: &str,
    mut applied: F,
) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool, String>>,
{
    let deadline = submitted + settle.timeout;
    loop {
        if applied().await? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "change {id} for {fqdn} was still {pending} {:?} after it was submitted",
                settle.timeout
            ));
        }
        tracing::debug!(
            event = "signer_relay_dns_01_change_awaited",
            outcome = "progress",
            provider = provider,
            name = %fqdn,
            change_id = %id,
        );
        tokio::time::sleep(settle.interval).await;
    }
}

/// The selected provider, built from `cfg`, and the absolute record name every
/// challenge is published at under alias mode (`None` without it).
///
/// Every refusal here is a startup error naming its key: a credential that
/// cannot be parsed will never start working on its own. Nothing is contacted,
/// except that `rfc2136.server` may be resolved — which is why the caller runs
/// this off its runtime.
pub(crate) fn build(
    cfg: &Dns01Config,
    outbound: Outbound,
    settle: Settle,
) -> anyhow::Result<(Arc<dyn DnsUpdater>, Option<String>)> {
    // The zone each provider writes in, for the alias check below; `None` for
    // `script`, which owns its zones.
    let (updater, zone): (Arc<dyn DnsUpdater>, Option<Name>) = match cfg.provider.as_str() {
        "rfc2136" => {
            let updater = Rfc2136Updater::from_config(&cfg.rfc2136)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "script" => (
            Arc::new(script::ScriptUpdater::from_config(
                &cfg.script,
                settle.timeout,
            )?),
            None,
        ),
        "cloudflare" => {
            let updater = cloudflare::CloudflareUpdater::from_config(&cfg.cloudflare, outbound)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "google" => {
            let updater = google::GoogleUpdater::from_config(&cfg.google, outbound, settle)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "route53" => {
            let updater = route53::Route53Updater::from_config(&cfg.route53, outbound, settle)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "digitalocean" => {
            let updater =
                digitalocean::DigitalOceanUpdater::from_config(&cfg.digitalocean, outbound)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "linode" => {
            let updater = linode::LinodeUpdater::from_config(&cfg.linode, outbound)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "dnsimple" => {
            let updater = dnsimple::DnsimpleUpdater::from_config(&cfg.dnsimple, outbound)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        "ovh" => {
            let updater = ovh::OvhUpdater::from_config(&cfg.ovh, outbound)?;
            let zone = updater.zone().clone();
            (Arc::new(updater), Some(zone))
        }
        other => anyhow::bail!(
            "unknown signer.relay.dns01.provider: {other} (supported: rfc2136, script, \
             cloudflare, route53, google, digitalocean, linode, dnsimple, ovh)"
        ),
    };

    // An alias the credential cannot write is refused now, not at the first
    // issuance.
    let alias = alias_record_name(&cfg.challenge_alias)?;
    if let (Some(alias), Some(zone)) = (&alias, &zone) {
        check_in_zone(zone, alias).map_err(|error| {
            anyhow::anyhow!(
                "signer.relay.dns01.challenge_alias cannot be published through \
                 signer.relay.dns01.{}.zone: {error}",
                cfg.provider
            )
        })?;
    }
    Ok((updater, alias))
}

/// Refuses `name` unless it lies inside `zone`, returning it parsed.
///
/// The one zone test, shared by every provider, by every update of each and by
/// the startup check on `challenge_alias`, so nothing can disagree about what
/// is inside. `name` is made absolute first, so a caller cannot get a test that
/// quietly compares a relative name against an absolute zone.
pub(crate) fn check_in_zone(zone: &Name, name: &str) -> Result<Name, String> {
    let absolute = if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    };
    let parsed =
        Name::from_utf8(&absolute).map_err(|error| format!("{name} is not a DNS name: {error}"))?;
    // The server or the API would answer for a name elsewhere anyway; refusing
    // here says why, and keeps a credential for one zone off every other.
    if !zone.zone_of(&parsed) {
        return Err(format!("{name} is outside the zone {zone}"));
    }
    Ok(parsed)
}

/// The configured zone `raw`, absolute, refused unless it is a plain DNS name.
///
/// Stricter than [`Name::from_utf8`] on purpose: the HTTP providers put the
/// zone into a URL path, so only letters, digits, `-`, `_` and `.` are let
/// through — a `/` or a `?` would address a different resource with the same
/// credential. A trailing dot is accepted, since `rfc2136.zone` is spelled with
/// one and most APIs spell it without.
pub(crate) fn zone_name(raw: &str, setting: &str) -> anyhow::Result<Name> {
    let zone = raw.trim().trim_end_matches('.');
    if zone.is_empty() {
        anyhow::bail!("{setting} is not set");
    }
    if !zone
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        anyhow::bail!("{setting} ({raw}) is not a DNS name");
    }
    Name::from_utf8(format!("{zone}."))
        .map_err(|error| anyhow::anyhow!("{setting} ({raw}) is not a DNS name: {error}"))
}

/// `name` relative to `zone`, as the record-id APIs want it: `_acme-challenge`
/// for `_acme-challenge.example.com.` in `example.com.`, and the empty string
/// for the apex. `name` has passed [`check_in_zone`] already.
pub(crate) fn relative_name(zone: &Name, name: &Name) -> String {
    let labels = name.num_labels() - zone.num_labels();
    name.iter()
        .take(usize::from(labels))
        .map(|label| String::from_utf8_lossy(label).into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

/// `name` with no trailing dot, the spelling every HTTP API takes.
pub(crate) fn bare(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_string()
}

/// Whether the TXT content a provider stored is `value`.
///
/// Providers disagree about quoting — Route 53 and Cloud DNS store a TXT value
/// in zone-file form (`"…"`), Cloudflare may hand back what it was given or a
/// quoted copy — so one pair of surrounding quotes is ignored. A challenge
/// value is base64url and never contains a quote itself, so this cannot make
/// two different values equal.
pub(crate) fn txt_eq(stored: &str, value: &str) -> bool {
    let stored = stored.trim();
    let unquoted = stored
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(stored);
    unquoted == value
}

/// The TXT record set at one name, for the providers whose unit of change is
/// the whole set (`route53`, `google`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TxtSet {
    pub(crate) ttl: u32,
    /// As the provider stores them: quoted, zone-file form.
    pub(crate) values: Vec<String>,
}

/// A record-set change: the exact set to remove, and the set to put in its
/// place. Submitted as one batch, the removal is what makes it a
/// compare-and-swap — the provider refuses it when the set has moved since it
/// was read.
pub(crate) type SetChange = (Option<TxtSet>, Option<TxtSet>);

/// The change that adds `value` to `current`, or `None` when it is there
/// already. A new set takes `ttl`; an existing one is rewritten at it too, so
/// a long-lived set does not keep a challenge value cached.
pub(crate) fn plan_add(current: Option<TxtSet>, value: &str, ttl: u32) -> Option<SetChange> {
    let quoted = format!("\"{value}\"");
    match current {
        Some(set) if set.values.iter().any(|stored| txt_eq(stored, value)) => None,
        Some(set) => {
            let mut values = set.values.clone();
            values.push(quoted);
            Some((Some(set), Some(TxtSet { ttl, values })))
        }
        None => Some((
            None,
            Some(TxtSet {
                ttl,
                values: vec![quoted],
            }),
        )),
    }
}

/// The change that removes `value` from `current` and keeps every other value
/// at the TTL it had; `None` when the value is not there.
pub(crate) fn plan_remove(current: Option<TxtSet>, value: &str) -> Option<SetChange> {
    let set = current?;
    if !set.values.iter().any(|stored| txt_eq(stored, value)) {
        return None;
    }
    let values: Vec<String> = set
        .values
        .iter()
        .filter(|stored| !txt_eq(stored, value))
        .cloned()
        .collect();
    let remaining = (!values.is_empty()).then_some(TxtSet {
        ttl: set.ttl,
        values,
    });
    Some((Some(set), remaining))
}

/// Turns `signer.relay.dns01.challenge_alias` into the absolute record name
/// every challenge is published at, or `None` when alias mode is off.
///
/// The value is a domain, not a record name: `_acme-challenge.` is prepended by
/// the same [`acme_proxy_net::challenge::dns_01::record_name`] the unaliased
/// path uses. A value already carrying that label is refused rather than
/// doubled, and so is a wildcard, which no CNAME can point at.
pub fn alias_record_name(alias: &str) -> anyhow::Result<Option<String>> {
    let alias = alias.trim();
    if alias.is_empty() {
        return Ok(None);
    }
    let bare = alias.trim_end_matches('.');
    if bare.starts_with('*') {
        anyhow::bail!("signer.relay.dns01.challenge_alias ({alias}) cannot be a wildcard");
    }
    if bare.to_ascii_lowercase().starts_with("_acme-challenge.") {
        anyhow::bail!(
            "signer.relay.dns01.challenge_alias ({alias}) is a domain: drop the leading \
             _acme-challenge., which is added to it"
        );
    }
    let name = format!("{}.", acme_proxy_net::challenge::dns_01::record_name(bare));
    Name::from_utf8(&name).map_err(|error| {
        anyhow::anyhow!("signer.relay.dns01.challenge_alias ({alias}) is not a DNS name: {error}")
    })?;
    Ok(Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A provider whose write is live when it returns overrides nothing:
    /// `await_applied` answers at once, whatever it is asked.
    #[tokio::test]
    async fn the_default_wait_has_nothing_to_wait_for() {
        struct Immediate;
        #[async_trait]
        impl DnsUpdater for Immediate {
            fn provider(&self) -> &'static str {
                "immediate"
            }
            async fn upsert_txt(&self, _: &str, _: &str) -> Result<(), String> {
                unreachable!()
            }
            async fn delete_txt(&self, _: &str, _: &str) -> Result<(), String> {
                unreachable!()
            }
        }
        assert_eq!(
            Immediate.await_applied("not even a name", "v").await,
            Ok(())
        );
    }

    /// A change waits until `poll_timeout` after it was **submitted**, not
    /// after the wait began: a batch awaited one record after another waits
    /// one budget in all. A change submitted longer ago than the budget is
    /// looked at once, then given up on.
    #[tokio::test]
    async fn a_change_waits_from_its_submission_not_from_the_call() {
        let settle = Settle {
            interval: Duration::from_millis(1),
            timeout: Duration::from_secs(60),
        };
        let Some(submitted) = Instant::now().checked_sub(Duration::from_secs(61)) else {
            return;
        };
        let mut polls = 0;
        let error = await_change(settle, submitted, "stub", "n.", "C1", "pending", || {
            polls += 1;
            async { Ok(false) }
        })
        .await
        .unwrap_err();
        assert_eq!(polls, 1);
        assert!(error.contains("still pending 60s after"), "{error}");

        let mut polls = 0;
        await_change(
            settle,
            Instant::now(),
            "stub",
            "n.",
            "C1",
            "pending",
            || {
                polls += 1;
                let done = polls == 3;
                async move { Ok(done) }
            },
        )
        .await
        .unwrap();
        assert_eq!(polls, 3);
    }

    /// The alias is a domain: `_acme-challenge.` is added once, the result is
    /// absolute with or without a trailing dot, and empty means "off".
    #[test]
    fn an_alias_becomes_one_absolute_record_name() {
        assert_eq!(alias_record_name("").unwrap(), None);
        assert_eq!(alias_record_name("  ").unwrap(), None);
        for alias in ["acme-alias.net", "acme-alias.net.", " acme-alias.net. "] {
            assert_eq!(
                alias_record_name(alias).unwrap().as_deref(),
                Some("_acme-challenge.acme-alias.net."),
                "{alias:?}"
            );
        }
    }

    #[test]
    fn an_unusable_alias_is_refused_by_key_name() {
        for (alias, expected) in [
            ("*.acme-alias.net", "wildcard"),
            ("_ACME-Challenge.acme-alias.net.", "drop the leading"),
            ("not a dns name", "not a DNS name"),
        ] {
            let error = alias_record_name(alias).unwrap_err().to_string();
            assert!(
                error.contains("challenge_alias") && error.contains(expected),
                "{alias:?}: {error}"
            );
        }
    }

    #[test]
    fn the_zone_check_takes_either_spelling_and_refuses_outsiders() {
        let zone = zone_name("example.com", "z").unwrap();
        for name in [
            "_acme-challenge.example.com.",
            "_acme-challenge.example.com",
        ] {
            assert!(check_in_zone(&zone, name).is_ok(), "{name}");
        }
        assert!(
            check_in_zone(&zone, "example.com").is_ok(),
            "the apex is inside"
        );
        for name in ["_acme-challenge.example.net.", "notexample.com."] {
            let error = check_in_zone(&zone, name).unwrap_err();
            assert!(error.contains("outside the zone"), "{error}");
        }
        assert!(
            check_in_zone(&zone, "not a dns name")
                .unwrap_err()
                .contains("not a DNS name")
        );
    }

    /// The zone goes into URL paths, so anything but a plain name is refused.
    #[test]
    fn a_zone_is_a_plain_name_or_refused() {
        for raw in ["example.com", "example.com.", "  Example.COM.  "] {
            assert!(zone_name(raw, "z").is_ok(), "{raw}");
        }
        for (raw, expected) in [
            ("", "is not set"),
            (" . ", "is not set"),
            ("example.com/../x", "not a DNS name"),
            ("example.com?x=1", "not a DNS name"),
            ("exa mple.com", "not a DNS name"),
        ] {
            let error = zone_name(raw, "signer.relay.dns01.x.zone")
                .unwrap_err()
                .to_string();
            assert!(
                error.starts_with("signer.relay.dns01.x.zone") && error.contains(expected),
                "{raw:?}: {error}"
            );
        }
    }

    #[test]
    fn a_name_is_made_relative_to_its_zone() {
        let zone = zone_name("example.com", "z").unwrap();
        let name = check_in_zone(&zone, "_acme-challenge.www.example.com.").unwrap();
        assert_eq!(relative_name(&zone, &name), "_acme-challenge.www");
        let apex = check_in_zone(&zone, "example.com.").unwrap();
        assert_eq!(relative_name(&zone, &apex), "");
        assert_eq!(bare(&name), "_acme-challenge.www.example.com");
    }

    /// A configuration for every provider, each in `example.com`.
    #[allow(clippy::field_reassign_with_default)] // one section per provider, as a file reads
    fn every_provider(
        dir: &acme_proxy_core::testutil::TempDir,
    ) -> Vec<(&'static str, Dns01Config)> {
        use acme_proxy_core::config::*;
        use base64::prelude::*;
        let key = BASE64_STANDARD.encode(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/rsa_test_key.pk8"
        )));
        let key_file = dir.path().join("google.json");
        std::fs::write(
            &key_file,
            serde_json::json!({
                "type": "service_account",
                "client_email": "dns@p.iam.gserviceaccount.com",
                "private_key": format!("-----BEGIN PRIVATE KEY-----\n{key}\n-----END PRIVATE KEY-----\n"),
            })
            .to_string(),
        )
        .unwrap();
        let zone = "example.com".to_string();
        let token = "t".to_string();
        let mut cfg = Dns01Config::default();
        cfg.rfc2136 = Rfc2136Config {
            server: "127.0.0.1:53".into(),
            zone: zone.clone(),
            tsig_key_name: "k.".into(),
            tsig_key_secret: BASE64_STANDARD.encode(b"0123456789abcdef"),
            tsig_key_secret_file: String::new(),
            tsig_algorithm: String::new(),
        };
        cfg.script.script_path = "/bin/true".into();
        cfg.cloudflare = CloudflareConfig {
            api_token: token.clone(),
            zone: zone.clone(),
            zone_id: "0123456789abcdef0123456789abcdef".into(),
            ..CloudflareConfig::default()
        };
        cfg.route53 = Route53Config {
            access_key_id: "AKID".into(),
            secret_access_key: token.clone(),
            hosted_zone_id: "Z1".into(),
            zone: zone.clone(),
            ..Route53Config::default()
        };
        cfg.google = GoogleDnsConfig {
            credentials_file: key_file.to_str().unwrap().into(),
            project: "p".into(),
            managed_zone: "z".into(),
            zone: zone.clone(),
        };
        cfg.digitalocean = DigitalOceanConfig {
            api_token: token.clone(),
            zone: zone.clone(),
            ..DigitalOceanConfig::default()
        };
        cfg.linode = LinodeConfig {
            api_token: token.clone(),
            domain_id: "1".into(),
            zone: zone.clone(),
            ..LinodeConfig::default()
        };
        cfg.dnsimple = DnsimpleConfig {
            api_token: token.clone(),
            account_id: "1".into(),
            zone: zone.clone(),
            ..DnsimpleConfig::default()
        };
        cfg.ovh = OvhConfig {
            endpoint: "ovh-eu".into(),
            application_key: "a".into(),
            application_secret: token.clone(),
            consumer_key: token,
            zone,
            ..OvhConfig::default()
        };
        [
            "rfc2136",
            "script",
            "cloudflare",
            "route53",
            "google",
            "digitalocean",
            "linode",
            "dnsimple",
            "ovh",
        ]
        .into_iter()
        .map(|provider| {
            let mut selected = cfg.clone();
            selected.provider = provider.to_string();
            (provider, selected)
        })
        .collect()
    }

    fn settle() -> Settle {
        Settle {
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(60),
        }
    }

    /// Every provider builds from its own section, takes an alias inside its
    /// zone, and refuses one outside it by naming its own `zone` key — except
    /// `script`, which has no zone to check.
    #[test]
    fn every_provider_builds_and_checks_the_alias_against_its_zone() {
        let dir = acme_proxy_core::testutil::TempDir::new("dns01-build");
        for (provider, mut cfg) in every_provider(&dir) {
            cfg.challenge_alias = "alias.example.com".into();
            let (updater, alias) = build(&cfg, stub::outbound(), settle())
                .unwrap_or_else(|error| panic!("{provider}: {error}"));
            assert_eq!(updater.provider(), provider, "the name its logs carry");
            assert_eq!(
                alias.as_deref(),
                Some("_acme-challenge.alias.example.com."),
                "{provider}"
            );

            cfg.challenge_alias = "alias.example.org".into();
            let outcome = build(&cfg, stub::outbound(), settle());
            if provider == "script" {
                assert!(outcome.is_ok(), "the script owns its zones");
                continue;
            }
            let error = outcome.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(
                error.contains(&format!("signer.relay.dns01.{provider}.zone"))
                    && error.contains("outside the zone"),
                "{provider}: {error}"
            );
        }
    }

    #[test]
    fn an_unknown_provider_is_refused_with_the_list() {
        let cfg = Dns01Config {
            provider: "bind-over-carrier-pigeon".into(),
            ..Dns01Config::default()
        };
        let error = build(&cfg, stub::outbound(), settle())
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("unknown signer.relay.dns01.provider: bind-over-carrier-pigeon"),
            "{error}"
        );
        assert!(error.contains("route53, google, digitalocean"), "{error}");
    }

    #[test]
    fn a_set_change_adds_and_removes_one_value() {
        let set = |ttl, values: &[&str]| TxtSet {
            ttl,
            values: values.iter().map(|v| (*v).to_string()).collect(),
        };
        assert_eq!(
            plan_add(None, "v", 60),
            Some((None, Some(set(60, &["\"v\""]))))
        );
        assert_eq!(
            plan_add(Some(set(300, &["\"o\""])), "v", 60),
            Some((
                Some(set(300, &["\"o\""])),
                Some(set(60, &["\"o\"", "\"v\""]))
            ))
        );
        assert_eq!(plan_add(Some(set(300, &["v"])), "v", 60), None);

        assert_eq!(plan_remove(None, "v"), None);
        assert_eq!(plan_remove(Some(set(300, &["\"o\""])), "v"), None);
        assert_eq!(
            plan_remove(Some(set(300, &["\"v\"", "\"o\""])), "v"),
            Some((
                Some(set(300, &["\"v\"", "\"o\""])),
                Some(set(300, &["\"o\""]))
            ))
        );
        assert_eq!(
            plan_remove(Some(set(300, &["\"v\""])), "v"),
            Some((Some(set(300, &["\"v\""])), None))
        );
    }

    #[test]
    fn one_pair_of_quotes_is_ignored_and_nothing_else() {
        assert!(txt_eq("abc", "abc"));
        assert!(txt_eq("\"abc\"", "abc"));
        assert!(txt_eq(" \"abc\" ", "abc"));
        assert!(!txt_eq("\"abc", "abc"));
        assert!(!txt_eq("abcd", "abc"));
        assert!(!txt_eq("\"\"abc\"\"", "abc"));
    }
}
