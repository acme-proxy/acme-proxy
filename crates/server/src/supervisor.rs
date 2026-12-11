//! The one task that serves reload requests for the life of the process.
//!
//! Reloads are serialized through it, and a generation is published into the
//! `watch` cells with no `.await` between the sends, so no request ever sees
//! half of one generation and half of the next. A reload that fails to build
//! publishes nothing.

use std::sync::Arc;

use tracing::{error, info, warn};

use acme_proxy_core::config::Config;

use super::Assembly;
use super::generation::{announce_endpoint, prepare_reload, publish_reload};
use super::sockets::{Role, announce_admin_listener, announce_metrics_listener};

/// The cells one generation is published into.
///
/// Held by the supervisor and by nothing else. Every field is a `watch::Sender`,
/// and `send_replace` is synchronous — so publishing a generation is a run of
/// sends with no `.await` between them, which no other task can interleave with.
/// That is what makes a reload atomic without a lock.
pub(super) struct Cells {
    pub(super) acme_router:
        tokio::sync::watch::Sender<axum::routing::RouterIntoService<axum::body::Body>>,
    pub(super) admin_router:
        tokio::sync::watch::Sender<axum::routing::RouterIntoService<axum::body::Body>>,
    pub(super) job_registry: tokio::sync::watch::Sender<Arc<acme_proxy_jobs::jobs::JobRegistry>>,
    /// The runner's own pacing. Separate from the registry above because the two
    /// reach it by different routes: the registry carries what a *handler*
    /// captured, this carries what the *loop* re-reads each pass.
    pub(super) jobs: tokio::sync::watch::Sender<Arc<acme_proxy_core::config::JobsConfig>>,
    /// The three sockets. Each carries its role's TLS mode as well, since both
    /// are read by the same accept loop and both are published the same
    /// synchronous way — see [`acme_proxy_net::listener::ListenerHandle`].
    pub(super) acme: acme_proxy_net::listener::ListenerHandle,
    pub(super) admin: acme_proxy_net::listener::ListenerHandle,
    pub(super) metrics: acme_proxy_net::listener::ListenerHandle,
    /// What the listener certificate managers read; see
    /// [`crate::listener_cert::View`].
    pub(super) listener_view: tokio::sync::watch::Sender<Arc<crate::listener_cert::View>>,
}

/// Serves reload requests for the life of the process.
///
/// One task, so reloads are serialised: two overlapping rebuilds could publish
/// their cells interleaved, and the second-newest generation would win some of
/// them. Ends when the last [`crate::reload::ReloadHandle`] is dropped, which is
/// what makes [`crate::reload::Reloads::none`] cost nothing.
pub(super) async fn supervise_reloads(
    roles: crate::RoleSet,
    mut reloads: crate::reload::Reloads,
    mut config: Arc<Config>,
    mut resolved: Vec<acme_proxy_core::config::EndpointConfig>,
    assembly: Arc<Assembly>,
    cells: Cells,
    mut swaps: tokio::sync::mpsc::UnboundedReceiver<crate::listener_cert::Listener>,
) {
    let mut generation: u64 = 1;
    let mut reloading = true;

    loop {
        // Two sources: reloads, and the TLS-only rebuilds a renewed listener
        // certificate asks for. Both are served here, one at a time, so a
        // rebuild never reads the certificate files while a reload is reading
        // them too. The loop outlives the reload source, which a caller with
        // no `SIGHUP` closes at once; it ends when both are closed.
        let request = tokio::select! {
            request = reloads.recv(), if reloading => match request {
                Some(request) => request,
                None => {
                    reloading = false;
                    continue;
                }
            },
            swap = swaps.recv() => match swap {
                Some(listener) => {
                    let handle = match listener {
                        crate::listener_cert::Listener::Acme => &cells.acme,
                        crate::listener_cert::Listener::Admin => &cells.admin,
                    };
                    swap_tls(&config, handle, listener);
                    continue;
                }
                None if reloading => {
                    // No manager is left to ask. Serve reloads alone.
                    let mut reloads_only = reloads;
                    while let Some(request) = reloads_only.recv().await {
                        reload_once(roles, request, &mut config, &mut resolved, &assembly, &cells, &mut generation).await;
                    }
                    return;
                }
                None => return,
            },
        };
        reload_once(
            roles,
            request,
            &mut config,
            &mut resolved,
            &assembly,
            &cells,
            &mut generation,
        )
        .await;
    }
}

/// Rebuilds one listener's TLS from its files under the current
/// configuration, and publishes it to `handle`. A failure keeps what is
/// served.
fn swap_tls(
    config: &Config,
    handle: &acme_proxy_net::listener::ListenerHandle,
    listener: crate::listener_cert::Listener,
) {
    use crate::listener_cert::Listener;
    let built = match listener {
        Listener::Acme => super::generation::acme_tls(config),
        Listener::Admin => super::generation::admin_tls(config),
    };
    match built {
        Ok(settings) => {
            handle.set_tls(settings);
            info!(
                event = "tls_cert_reloaded",
                outcome = "success",
                listener = listener.label(),
            );
        }
        Err(error) => error!(
            event = "tls_cert_reload_failed",
            outcome = "failure",
            listener = listener.label(),
            error = %error,
        ),
    }
}

/// Serves one reload request: build, publish, answer.
async fn reload_once(
    roles: crate::RoleSet,
    request: crate::reload::ReloadRequest,
    config: &mut Arc<Config>,
    resolved: &mut Vec<acme_proxy_core::config::EndpointConfig>,
    assembly: &Arc<Assembly>,
    cells: &Cells,
    generation: &mut u64,
) {
    {
        let started = std::time::Instant::now();
        info!(
            event = "server_config_reload_requested",
            outcome = "progress",
            generation = *generation,
        );

        // The build phase runs on a blocking thread, and that is not a
        // precaution: `RelaySigner::from_config` contacts the upstream the first
        // time it is built for an account with no `kid` sidecar yet, on a scoped
        // OS thread it then *joins*. Mounting a relay endpoint by `SIGHUP` would
        // otherwise park a runtime worker for as long as
        // `signer.relay.poll_timeout` allows — five minutes by default —
        // with every connection that worker was polling parked behind it. The
        // publish phase stays on this task, where its lack of an await point is
        // what makes a generation unobservable half-applied.
        let outcome = {
            let config = config.clone();
            let resolved = resolved.clone();
            let assembly = assembly.clone();
            tokio::task::spawn_blocking(move || {
                prepare_reload(roles, &config, &resolved, &assembly)
            })
            .await
            .unwrap_or_else(|error| {
                Err(crate::reload::ReloadError::Build(format!(
                    "the reload build task did not finish: {error}"
                )))
            })
        };
        // A CA this reload mounted has no stored CRL yet, and the read side
        // never signs one. Stored here, before the routers that serve it are
        // published, for startup's reason — see `store_first_crls`. Run over
        // every CA of the new generation, once each: for one already serving, a
        // refresh that finds a fresh CRL and nothing expired signs nothing.
        if let Ok(prepared) = &outcome
            && roles.has(super::ProcessRole::Worker)
        {
            super::store_first_crls(prepared.signers()).await;
        }
        let outcome = outcome.map(|prepared| {
            publish_reload(prepared, config, assembly, cells, *generation + 1, started)
        });

        match outcome {
            Ok(reloaded) => {
                let report = reloaded.report;
                *config = reloaded.config;
                *resolved = reloaded.resolved;
                *generation = report.generation;
                info!(
                    event = "server_config_reloaded",
                    outcome = "success",
                    generation = report.generation,
                    endpoints = ?report.endpoints,
                    job_kinds = ?report.job_kinds,
                    tls_reloaded = report.tls_reloaded,
                    admin_tls_reloaded = report.admin_tls_reloaded,
                    listeners_rebound = ?report.listeners_rebound,
                    logging_reloaded = report.logging_reloaded,
                    duration_ms = acme_proxy_core::logfields::millis(report.duration),
                );
                // After the reload's own line, and under the new configuration,
                // since that is what these describe. Each is the same
                // announcement startup makes for a listener that has just come
                // up — including the panel's two warnings, which is why this is
                // here rather than inside the synchronous publishing run.
                for (role, address) in reloaded.opened {
                    match role {
                        Role::Acme => info!(
                            event = "server_listening",
                            outcome = "success",
                            bind_address = %address,
                            protocol = if config.server.tls.enabled { "https" } else { "http" }
                        ),
                        Role::Admin => {
                            announce_admin_listener(config, &assembly.database, &address).await;
                        }
                        Role::Metrics => announce_metrics_listener(&address),
                    }
                }
                // An endpoint this reload mounted really did come up, so it gets
                // the same announcement and the same notification startup makes
                // for one. An endpoint that was *already* mounted stays silent:
                // `endpoint_mounted` is a lifecycle event and not a heartbeat,
                // and re-firing it per `SIGHUP` would make the notify surface
                // noisiest in exactly the config-managed deployments that would
                // least want it. Here rather than in the publishing run because
                // dispatching reaches the database.
                for endpoint in reloaded.mounted {
                    announce_endpoint(&endpoint).await;
                }
                if let Some(respond) = request.respond {
                    let _ = respond.send(Ok(report));
                }
            }
            Err(error) => {
                // Two names, because they are two different things for whoever
                // is reading: a refusal is a configuration an operator must
                // change, a failure is one the server could not build.
                match &error {
                    crate::reload::ReloadError::Frozen { .. } => warn!(
                        event = "server_config_reload_refused",
                        outcome = "failure",
                        generation = *generation,
                        reason = error.kind(),
                        error = %error,
                    ),
                    _ => error!(
                        event = "server_config_reload_failed",
                        outcome = "failure",
                        generation = *generation,
                        reason = error.kind(),
                        error = %error,
                    ),
                }
                if let Some(respond) = request.respond {
                    let _ = respond.send(Err(error));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listener_cert::Listener;
    use crate::listener_cert::tests::Events;

    /// A renewed certificate is published to its listener; a pair that does
    /// not load is reported and publishes nothing, so the listener keeps
    /// serving the one it had.
    #[tokio::test]
    async fn a_swap_publishes_a_pair_that_loads_and_reports_one_that_does_not() {
        let events = Events::default();
        let _recording = events.install();
        let dir = acme_proxy_core::testutil::TempDir::new("swap");
        let mut config = Config::default();
        config.server.base_url = "https://localhost".into();
        config.server.tls.enabled = true;
        config.server.tls.cert_path = dir.join("server.pem").display().to_string();
        config.server.tls.key_path = dir.join("server.key").display().to_string();
        let (_socket, handle) = acme_proxy_net::listener::spawn("acme", None, None);

        swap_tls(&config, &handle, Listener::Acme);
        assert_eq!(events.count("tls_cert_reloaded"), 1);

        let other_key = acme_proxy_net::tls::generate_listener_key().unwrap();
        std::fs::write(&config.server.tls.key_path, other_key).unwrap();
        swap_tls(&config, &handle, Listener::Acme);
        assert_eq!(events.count("tls_cert_reload_failed"), 1);
        assert_eq!(events.count("tls_cert_reloaded"), 1);
    }
}
