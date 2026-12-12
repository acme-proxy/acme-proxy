//! The split deployment of `doc/src/getting_started/compose_roles.md`, run for
//! real: PostgreSQL, `init` once, then `worker`, `acme` and `admin` each in a
//! container of its own over that one database, with the CA certificate on a
//! shared volume and the key on a volume only the worker mounts.
//!
//! `tests/roles.rs` runs the roles as processes over one file; what only this
//! shows is the deployment as documented: the image, the volume layout and
//! its ownership, PostgreSQL, and a certbot that talks to the `acme` container
//! alone while the certificate is signed in another.

use crate::common::{container_runtime, ensure_images_built};
use std::process::Command;
use testcontainers::core::wait::ExitWaitStrategy;
use testcontainers::core::{AccessMode, Mount, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::process::Command as TokioCommand;

/// Removes the network and the named volumes, however the test ends. Declared
/// before the containers, so it is dropped after them.
struct Cleanup {
    network: String,
    volumes: Vec<String>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new(container_runtime())
            .args(["network", "rm", "-f", &self.network])
            .status();
        for volume in &self.volumes {
            let _ = Command::new(container_runtime())
                .args(["volume", "rm", "-f", volume])
                .status();
        }
    }
}

async fn exec(container: &ContainerAsync<GenericImage>, script: &str) -> (bool, String, String) {
    let output = TokioCommand::new(container_runtime())
        .args(["exec", container.id(), "sh", "-c", script])
        .output()
        .await
        .expect("podman exec");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

async fn logs(container: &ContainerAsync<GenericImage>) -> String {
    let output = TokioCommand::new(container_runtime())
        .args(["logs", container.id()])
        .output()
        .await
        .expect("podman logs");
    String::from_utf8_lossy(&output.stderr).to_string() + &String::from_utf8_lossy(&output.stdout)
}

#[tokio::test]
#[ignore]
async fn split_roles_over_postgresql_issue_a_certificate() {
    tokio::task::spawn_blocking(ensure_images_built)
        .await
        .expect("image build task panicked");

    let id = uuid::Uuid::now_v7();
    let network = format!("e2e-roles-{id}");
    let (ca, ca_key, admin_tls) = (
        format!("e2e-ca-{id}"),
        format!("e2e-ca-key-{id}"),
        format!("e2e-admin-tls-{id}"),
    );
    let _cleanup = Cleanup {
        network: network.clone(),
        volumes: vec![ca.clone(), ca_key.clone(), admin_tls.clone()],
    };
    let status = TokioCommand::new(container_runtime())
        .args(["network", "create", &network])
        .status()
        .await
        .unwrap();
    assert!(status.success(), "could not create the network");

    let postgres_host = format!("postgres-{id}");
    let postgres = GenericImage::new("docker.io/library/postgres", "17")
        .with_network(&network)
        .with_container_name(&postgres_host)
        .with_env_var("POSTGRES_USER", "acme")
        .with_env_var("POSTGRES_DB", "acme")
        .with_env_var("POSTGRES_PASSWORD", "acme")
        .start()
        .await
        .expect("PostgreSQL");
    // Over TCP: during its first-start initialisation the server listens on
    // its Unix socket only, so a TCP answer is the real server.
    let mut ready = false;
    for _ in 0..120 {
        if exec(&postgres, "pg_isready -h 127.0.0.1 -U acme -d acme")
            .await
            .0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(ready, "PostgreSQL never became ready");

    let acme_host = format!("acme-{id}");
    let base_url = format!("http://{acme_host}:3000");
    let database_url = format!("postgres://acme:acme@{postgres_host}/acme");
    let role = |name: &str, wait: WaitFor| {
        GenericImage::new("acme-proxy-e2e", "latest")
            .with_wait_for(wait)
            .with_network(&network)
            .with_container_name(format!("{name}-{id}"))
            .with_env_var("ACME_PROXY_DATABASE__URL", &database_url)
            .with_env_var("ACME_PROXY_SERVER__BASE_URL", &base_url)
            .with_env_var("ACME_PROXY_SERVER__BIND_ADDRESS", "[::]:3000")
            .with_env_var("ACME_PROXY_ENDPOINTS__DEFAULT__ENABLED", "true")
            .with_env_var("ACME_PROXY_CHALLENGE__BYPASS", "true")
            .with_env_var("ACME_PROXY_SIGNER__LOCAL_CA__CERT_PATH", "/data/ca/ca.pem")
            .with_env_var("ACME_PROXY_SIGNER__LOCAL_CA__CRL_PATH", "/data/ca/ca.crl")
            .with_env_var("RUST_LOG", "acme_proxy=info")
    };

    // `init` once, alone, before any role: the roles refuse a schema behind.
    let init = role(
        "init",
        WaitFor::exit(ExitWaitStrategy::new().with_exit_code(0)),
    )
    .with_cmd(["init"])
    .with_env_var(
        "ACME_PROXY_SIGNER__LOCAL_CA__KEY_PATH",
        "/data/ca-key/ca.key",
    )
    .with_mount(Mount::volume_mount(&ca, "/data/ca"))
    .with_mount(Mount::volume_mount(&ca_key, "/data/ca-key"))
    .start()
    .await
    .expect("init");
    let init_logs = logs(&init).await;
    drop(init);

    let worker = role("worker", WaitFor::message_on_stdout("server_startup"))
        .with_cmd(["serve", "--role", "worker"])
        .with_env_var(
            "ACME_PROXY_SIGNER__LOCAL_CA__KEY_PATH",
            "/data/ca-key/ca.key",
        )
        .with_mount(Mount::volume_mount(&ca, "/data/ca"))
        .with_mount(Mount::volume_mount(&ca_key, "/data/ca-key"))
        .start();
    let acme = role("acme", WaitFor::message_on_stdout("server_startup"))
        .with_container_name(&acme_host)
        .with_cmd(["serve", "--role", "acme"])
        .with_mount(Mount::volume_mount(&ca, "/data/ca").with_access_mode(AccessMode::ReadOnly))
        .start();
    let admin = role("admin", WaitFor::message_on_stdout("server_startup"))
        .with_cmd(["serve", "--role", "admin"])
        .with_env_var(
            "ACME_PROXY_ADMIN__TLS__CERT_PATH",
            "/data/admin-tls/admin.pem",
        )
        .with_env_var(
            "ACME_PROXY_ADMIN__TLS__KEY_PATH",
            "/data/admin-tls/admin.key",
        )
        .with_mount(Mount::volume_mount(&ca, "/data/ca").with_access_mode(AccessMode::ReadOnly))
        .with_mount(Mount::volume_mount(&admin_tls, "/data/admin-tls"))
        .start();
    let (worker, acme, admin) = tokio::join!(worker, acme, admin);
    let worker = worker.unwrap_or_else(|e| panic!("worker: {e}\ninit:\n{init_logs}"));
    let acme = acme.expect("acme");
    let admin = admin.expect("admin");

    // The key is on the worker's volume alone.
    let (has_key, _, _) = exec(&acme, "test -e /data/ca-key/ca.key").await;
    assert!(!has_key, "the acme container can see the CA key");

    let certbot = GenericImage::new("certbot-e2e", "latest")
        .with_entrypoint("sh")
        .with_cmd(["-c", "trap 'exit 0' TERM; sleep infinity & wait"])
        .with_network(&network)
        .with_container_name(format!("certbot-{id}"))
        .start()
        .await
        .expect("certbot");
    let (ok, out, err) = exec(
        &certbot,
        &format!(
            r#"
        set -e
        mkdir -p /tmp/webroot
        certbot certonly --domains roles.lab \
            --server {base_url}/endpoint/default/directory \
            --agree-tos --register-unsafely-without-email \
            --config-dir /tmp/certbot/config --work-dir /tmp/certbot/work --logs-dir /tmp/certbot/logs \
            --non-interactive --webroot --webroot-path /tmp/webroot
    "#
        ),
    )
    .await;
    let (acme_logs, worker_logs) = (logs(&acme).await, logs(&worker).await);
    assert!(
        ok,
        "certbot failed:\n{out}\n{err}\nACME:\n{acme_logs}\nWORKER:\n{worker_logs}"
    );

    // Finalized where the client is, signed where the key is.
    assert!(acme_logs.contains("server_role_no_worker"), "{acme_logs}");
    assert!(acme_logs.contains("/finalize"), "{acme_logs}");
    assert!(
        !acme_logs.contains("event=\"order_finalized\""),
        "{acme_logs}"
    );
    assert!(worker_logs.contains("order_finalized"), "{worker_logs}");

    // The admin role reads the same database.
    let (ok, orders, err) = exec(&admin, "acme-proxy order list --status valid --json").await;
    assert!(ok, "order list in the admin container failed: {err}");
    assert!(orders.contains("roles.lab"), "{orders}");
    assert!(logs(&admin).await.contains("server_startup"));
}
