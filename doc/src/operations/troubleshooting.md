# Troubleshooting

This section covers common issues when operating `acme-proxy` in production.

## The server refuses to start

Several configuration mistakes are deliberately fatal at startup rather than
silently degrading at runtime. The log line names the problem in each case.

| Message | Cause | Fix |
| --- | --- | --- |
| `no enabled [endpoints]` | No endpoint is defined, or all are `enabled = false`. The server serves ACME only through endpoints. | Add `[endpoints.default]`, or set `ACME_PROXY_ENDPOINTS__DEFAULT__ENABLED=true`. |
| Unknown or empty `challenge.enabled` | The list is empty or names a type that does not exist. This is fatal **even with `challenge.bypass = true`** — a bypassing server still has to advertise a challenge type. | Use one or more of `http-01`, `dns-01`, `tls-alpn-01`. |
| `filter.check.<name> has neither allow nor deny entries` | An `allowed_ip` or `path` check with both lists empty permits everything, so it is a no-op and almost certainly a mistake. | Populate `filter.check.<name>.allow` or `.deny`, or delete the check and any rule naming it. |
| `request_timeout` too small | It must exceed `signer.custom.timeout` when that backend is configured with its `crl` or `renewal_info` hook on — those hooks run *inline* inside a request, so a smaller whole-request deadline would cut them off every time. `challenge.timeout` and the script's `issue` hook are **not** checked against it: both run in the job queue. | Raise `server.request_timeout`. |
| Two endpoints sharing `ca.key` but differing elsewhere | One CA key under two `[signer]` configurations would issue under two policies from one identity. | Make the `[signer]` sections identical (they then share one backend), or give each endpoint its own CA files. |
| An entry name with an underscore | `[filter.check.*]`, `[filter.rule.*]`, `[notify.custom.*]`, `[notify.webhook.*]` and endpoint names must match `^[a-z0-9-]+$`. The name is also an environment-variable segment, which the config crate lowercases. | Use hyphens: `threat-intel`, not `threat_intel`. |
| A `custom` notify backend enabled with no entries | `"custom"` is listed in `notify.enabled` while `notify.custom_enabled` is empty. | Populate `notify.custom_enabled`, or drop `"custom"`. |
| `filter.enabled is no longer a setting` | A 0.1.x `[filter]` section. The flat all-must-pass chain was replaced wholesale by named checks and rules; `filter.exempt_paths` and `filter.custom_enabled` are refused the same way. | Declare each filter as a `[filter.check.<name>]` with a `type`, write a `[filter.rule.<name>]` whose `when` names them, and list the rules in `filter.rules`. See [Filters](../filters/index.md). |
| `[filter.rule.<name>] is configured but filter.rules is empty` | A rule is declared but nothing selects it, so the policy it describes would never run. Inherited rules count: an endpoint that leaves `filter.rules` empty meets this too. | List the rule in `filter.rules`, or delete it. |
| Upstream requires EAB, no `.kid` sidecar | The `relay` backend has never registered with the upstream. | Run `acme-proxy upstream register --endpoint <name> --eab-kid …`, or set `signer.relay.eab.kid`/`hmac_key` in configuration. |
| `key_source = "pkcs11"` … `built without` | `signer.local_ca.key_source = "pkcs11"` on a binary with no PKCS#11 support. Deliberately fatal rather than falling back to the file key, which would silently leave the CA key on disk. | Rebuild with `cargo build --release --features hsm`. |
| A PKCS#11 key that is not the certified one | The token key's public key does not match `cert_path` — almost always a wrong `key_label`. | See [Hardware Keys](../signers/local_ca_hsm.md#troubleshooting). |
| `admin.bind_address … is not loopback while admin.tls.enabled is false` | The session cookie is always sent `Secure`, which a browser will not store over plain HTTP on anything but `localhost`. Refused rather than warned about, because the symptom is otherwise "signing in succeeds and then immediately signs you out" with nothing in any log to explain it. | Set `admin.tls.enabled = true`, or bind `127.0.0.1` and reach the panel through an SSH tunnel. |
| `metrics.bind_address and … are both` | The metrics endpoint is a listener of its own and cannot share a socket with the ACME or admin one. Checked at startup **and** on every reload. | Give it its own port. |
| `notify.webhook.<entry>.body is not a valid template` (likewise `.url`, `.method`, `.headers`) | Every webhook entry is compiled and validated at startup: the body template, the URL, a verb outside POST/PUT/PATCH, and a header name or value a wire format will not carry. Deliberately fatal — a broken entry would otherwise become a permanent delivery failure discovered on the first event that mattered. | Fix the entry. See [Webhook](../notifications/webhook.md). |
| `admin.template_dir … is not a directory`, or a template that does not compile | The panel's per-file overrides are compiled at startup for the same reason, so a broken one refuses to start rather than serving a `500` later. | Point it at a directory, or leave it empty for the compiled-in defaults. See [Customizing the Panel](webadmin_templates.md). |
| A `[proxy]` URL that is not `http://`, or a `no_proxy` entry with a port | `proxy.http_url` / `proxy.https_url` name the proxy to dial, which is spelled `http://host:port` even for HTTPS targets; there is no SOCKS support. A `no_proxy` entry matches a host or a network, never a port. | Drop the scheme to `http://`, and the port from the `no_proxy` entry. |
| `ipam.phpipam.sources` naming `vip` or `fhrp` | phpIPAM records neither roles nor redundancy groups, so those two sources exist only for NetBox. Refused by name rather than silently returning nothing. | Use `dns_name`, `custom_field` or `device`. See [phpIPAM](../ipam/phpipam.md). |

Failures specific to a hardware CA key — PIN, token, slot and mechanism problems
— have their own table in
[Hardware Keys (PKCS#11)](../signers/local_ca_hsm.md#troubleshooting).

## A wildcard order is rejected

- **Symptoms** — `newOrder` for `*.example.com` returns `rejectedIdentifier`
  naming `dns-01`.
- **Cause** — Wildcards can only be proven with a DNS challenge, so `acme-proxy`
  accepts them only when `dns-01` is among `challenge.enabled`.
- **Fix** — Add `dns-01` to `challenge.enabled`. See [Challenge
  Validation](../challenges/index.md#wildcards).

## A client suddenly cannot order anything

- **Symptoms** — Every order-side request from one client returns
  `unauthorized`.
- **Cause** — The account has been deactivated — by the client itself, or by
  `acme-proxy account deactivate`. Deactivation is permanent and blocks all
  issuance.
- **Fix** — The client must register a new account.

## An order sits in `processing` and never finishes

- **Symptoms** — A client polls an order that reached `processing` and stays
  there.
- **Cause** — Every backend signs in a background job: `finalize` queues a
  `signer_issue` job and answers `processing`, and a process running the
  `worker` role picks it up. The relay then hands over to a
  `signer_relay_issue` job of its own while the upstream works. A job that has
  not finished is waiting for a worker, waiting out a backoff after a retryable
  failure, or retired for good — and the order object itself will not say which.
  If no process runs `worker`, nothing is ever signed: see
  [Separate Role Processes](../getting_started/roles.md).
- **Fix** — Ask the queue:

```bash
# What is the job doing, and how many attempts has it spent?
acme-proxy jobs list --kind signer_issue --limit 20
acme-proxy jobs list --kind signer_relay_issue --limit 20

# The backend's own error text — for a relay, the upstream's, and its URLs.
acme-proxy jobs show <job-id>
```

  A job still `ready` is waiting for its next attempt at the `run_at` it
  prints — `acme-proxy jobs run-now <id>` pulls that forward. A `failed` one has
  spent its budget: `run-now` grants exactly one more attempt, and
  `acme-proxy jobs cancel <id>` abandons the ACME order so the client stops
  polling and can order again. See [Job queue](cli.md#job-queue), and
  `job_run_abandoned` in [Monitoring](monitoring.md#structured-events) for the
  log line that says it happened.

## A relayed `dns-01` order fails

- **Symptoms** — Orders at a `relay` endpoint with `challenge_strategy =
  "dns01"` end `invalid`, or stay `processing` while the relay job retries.
  `upstream_relay_failed` carries the upstream's or the provider's error.
- **Cause** — One of three places, each with its own wording in that error:
  - **The provider refused the write.** The provider's own message, a `401` or
    `403` for a credential it does not accept, or a name "outside the zone"
    refused before anything was sent: `zone` does not hold the challenge name,
    or `challenge_alias` is outside `zone`.
  - **The upstream looked before the record was served.** The upstream's
    `unauthorized` or "incorrect TXT record" for a record the provider did
    write: the propagation delay is too short for the provider's nameservers,
    Linode above all.
  - **The upstream looked at another name.** In alias mode, the CNAME from
    `_acme-challenge.<domain>` to the alias name is missing or points elsewhere,
    so the CA finds nothing at the name it follows.
- **Fix** — Read the failure first:

```bash
acme-proxy jobs list --kind signer_relay_issue --limit 20
acme-proxy jobs show <job-id>
RUST_LOG=acme_proxy=debug acme-proxy serve   # signer_relay_dns_01_* lines
```

  Check the record from outside while an attempt runs (`dig TXT
  _acme-challenge.www.example.com @1.1.1.1`): absent means the provider side,
  present means the timing or the CNAME. Raise
  `signer.relay.dns01.propagation.delay`, and `signer.relay.poll_timeout` above
  it, for a slow provider. A `signer_relay_dns_01_cleanup_failed` warning
  means a value was left at the name; it is harmless to the next order and can
  be removed by hand. Each provider's credentials and quirks are on
  [DNS Providers](../signers/dns_providers.md).

## A listener keeps serving its self-signed certificate

- **Symptoms** — `[server.tls.acme]` or `[admin.tls.acme]` is set, yet the
  listener goes on presenting the self-signed certificate it started with.
- **Cause** — The listener has placed its order (`tls_cert_order_submitted`)
  but nothing has signed it, or the endpoint refused it:
  - **No process runs the `worker` role.** The listener's order is signed by
    the worker like any client's; an `acme`-only deployment queues it for ever.
  - **The endpoint refused the order** (`tls_cert_renewal_failed`, retried one
    `check_interval` later): a name that is not a DNS name, more names than
    `order.max_identifiers`, or a `profile` the endpoint's signer does not
    offer.
  - **The signer failed it.** For a `relay`, everything under [A relayed
    `dns-01` order fails](#a-relayed-dns-01-order-fails) applies: the order is
    an ordinary relayed order.
- **Fix** — `acme-proxy order list --endpoint <name>` shows the listener's
  order and its status, and `acme-proxy jobs list --kind signer_issue` the job
  signing it. Once the worker signs, `tls_cert_renewed` is logged and the next
  connection gets the new certificate, without a restart. See
  [TLS Termination](../features/tls_termination.md#certificates-from-an-endpoint).

## `404` on a `/profile/…` URL after upgrading to 0.8

- **Symptoms** — After the upgrade, a client's renewal fails with `404` on its
  directory URL, or relying parties cannot fetch a CRL or a CA certificate.
- **Cause** — 0.8 renamed endpoints' URLs from `/profile/<name>/…` to
  `/endpoint/<name>/…`, with no alias. A client still configured with the old
  directory URL, and a certificate whose CRL or issuer URL was written under
  the old path, both ask for a URL that no longer exists.
- **Fix** — Point each client at `/endpoint/<name>/directory`, and keep the old
  CRL and CA paths answering through a rewrite in the reverse proxy until the
  certificates naming them have expired. Both are walked through in
  [Upgrading from 0.7 to 0.8](../getting_started/upgrading.md#from-07-to-08).

## SQLite database locks

- **Symptoms** — The server logs show `database is locked` errors during high
  concurrency order creation.
- **Cause** — The database may not be utilizing Write-Ahead Logging (WAL) or
  your filesystem does not support proper locking mechanisms (e.g., NFS).
- **Fix** — Ensure `acme-proxy` is running on a local filesystem and
  `journal_mode = WAL` is applied. (The server automatically attempts to enable
  WAL on startup).

## The database stops answering

- **Symptoms** — `GET /ready` answers `503` and `server_readiness_failed` is
  logged; ACME requests fail with `serverInternal`, or queue until they time
  out. On PostgreSQL this is usually a server that is down, unreachable, or in
  the middle of a failover.
- **Cause** — Every request and every job touches the database, so nothing
  progresses without it. The pool is per process, which is why
  `acme_proxy_database_pool_connections{state="idle"}` stuck at `0` on one
  process points at queries that are slow, while a `503` on every process
  points at the server itself.
- **Fix** — Restore the database rather than restarting `acme-proxy`: a
  process whose database returns picks up where it stopped, and the job queue
  loses nothing. Keep load balancers on `/ready` and liveness probes on
  `/health`, so a database outage takes instances out of rotation instead of
  restarting them — see [Monitoring](monitoring.md#readiness) and
  [High Availability](../getting_started/high_availability.md).

## Reading the database directly

When the CLI cannot answer a question — usually "what does the row actually
say?" — the database is readable while the server runs: SQLite's WAL allows a
reader alongside the writer, and PostgreSQL's MVCC does the same.

The recipes are SQLite's, where an id is sixteen bytes and is matched with
`unhex(replace('<uuid>','-',''))`. On PostgreSQL, run them in `psql`, compare
ids as plain strings, and read the epoch-second columns with
`to_timestamp(created_at)` — see
[Database Schema → Reading it directly](../dev/database.md#reading-it-directly).

```bash
# Which migrations have run, and did they all succeed?
sqlite3 sqlite.db "SELECT version, description, success FROM _sqlx_migrations;"

# Everything this server refused in the last day, and why.
sqlite3 sqlite.db "SELECT datetime(created_at,'unixepoch'), event, endpoint, client_ip, reason
                     FROM audit_log WHERE outcome = 'failure'
                      AND created_at > strftime('%s','now','-1 day');"

# An order that will not progress: its status and its authorizations'.
sqlite3 sqlite.db "SELECT o.status, a.identifier, a.status, c.type, c.status, c.error
                     FROM orders o JOIN authorizations a ON a.order_id = o.id
                     JOIN challenges c ON c.authz_id = a.id
                    WHERE o.id = unhex(replace('…','-',''));"
```

> Read, do not write. The `CHECK` constraints will catch an impossible status,
> but nothing re-syncs the in-memory state a running handler is holding. Use the
> [Admin CLI](cli.md) to change anything.

**Backups must include the WAL** — see [Backup & Restore](backup.md).

The schema itself — every table, constraint and index, and why each is shaped
the way it is — is documented in [Database Schema](../dev/database.md).

## Upstream Let's Encrypt rate limits

- **Symptoms** — Order finalization fails with HTTP 429 Too Many Requests from
  the upstream CA.
- **Cause** — When using the `relay` signer backend, all internal clients
  share a single external ACME account. Let's Encrypt applies rate limits (e.g.,
  50 certificates per registered domain per week).
- **Fix** — Request a rate limit increase for the root domain you are relaying,
  or implement careful caching mechanisms on your internal servers to prevent
  excessive renewals.

## Network challenge blockages

- **Symptoms** — Order stays in `pending` state, or challenge verification
  fails.
- **Cause** — If `challenge.bypass = false`, the server must reach the internal
  client over HTTP (port 80) or DNS to verify domain ownership. Firewalls might
  be blocking this internal callback.
- **Fix** — Ensure the host running `acme-proxy` has egress network access to
  reach the internal servers requesting certificates.

## EAB registration fails

- **Symptoms** — Client receives an error stating `External Account Binding is
  required`.
- **Cause** — The client is connecting to an endpoint that requires EAB, but did
  not provide the `kid` and `hmac` credentials.
- **Fix** — Create EAB credentials using the `acme-proxy eab create` CLI command
  and configure the client to use them.

## Order finalization fails (413 payload too large)

- **Symptoms** — Finalizing the order returns a 413 error.
- **Cause** — The encoded Certificate Signing Request (CSR) exceeds the
  `server.max_body_bytes` limit (default 128 KiB).
- **Fix** — Ensure your client is not generating excessively large CSRs or
  increase the limit in your configuration.

## Order finalization fails (`badCSR`: identifier mismatch)

- **Symptoms** — Finalizing the order returns `400 badCSR` complaining about the
  requested identifiers.
- **Cause** — The DNS Subject Alternative Names in your CSR are not *exactly*
  the set of names the order authorized. The comparison is set equality, so an
  extra name fails just as an omitted one does.
- **Fix** — Configure your ACME client to put every ordered domain — and nothing
  else — into the CSR's SANs.

## Order finalization fails (`badCSR`: common name)

- **Symptoms** — `400 badCSR`, "CSR common name is a domain the order does not
  cover".
- **Cause** — The CSR's Subject Common Name looks like a DNS name that the order
  does not authorize. `acme-proxy` does **not** ignore the CN: a domain-shaped
  CN must be covered by the order, precisely so a name cannot be smuggled past
  the identifier filters by moving it out of the SANs.
- **Fix** — Either add that name to the order, or drop the CN. A CN that is not
  domain-shaped — a human label like `rcgen self signed cert` — is tolerated and
  ignored. Note that the `local_ca` signer empties the subject entirely on the
  issued certificate, so a CN is never carried through to the leaf.

## Order finalization fails (`badCSR`: non-DNS SAN)

- **Symptoms** — `400 badCSR` from the `local_ca` signer for a CSR containing an
  IP, email or URI SAN.
- **Cause** — `local_ca` accepts DNS SANs only, and rejects anything else
  outright rather than stripping it.
- **Fix** — Remove the non-DNS SANs from the CSR.

## Connection refused or 503 service unavailable

- **Symptoms** — High-throughput ACME clients receive HTTP 503 errors during
  bursts.
- **Cause** — The server's load shedder activated because the number of
  concurrent in-flight requests exceeded `server.max_concurrent_requests`.
- **Fix** — Increase `max_concurrent_requests` and `admission_wait`, or
  configure your client to retry with exponential backoff.
