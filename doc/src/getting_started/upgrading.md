# Upgrading

Replace the binary, **migrate**, and restart. The schema is **append-only as of
0.1.0** — a new release only ever adds migrations, never rewrites
the ones your database has already applied.

Migrations no longer run as a side effect of opening the database. `acme-proxy
serve` running the `worker` role (which the default does) still applies them at
startup, so a single-process deployment can simply restart; anything else — an
admin command, or a split deployment's `acme`/`admin` process — checks the
schema and refuses by name until `acme-proxy migrate` has run.

```bash
systemctl stop acme-proxy
install -m 0755 acme-proxy /usr/local/bin/acme-proxy
acme-proxy migrate          # explicit; the default `serve` would also do it
systemctl start acme-proxy
journalctl -u acme-proxy -n 50
```

A container is upgraded the same way, with the image tag in place of the binary:
pull the new tag, migrate with it against the same `/data`, then recreate the
container on it. With Docker Compose, after changing the `image:` line:

```bash
docker compose pull
docker compose stop acme-proxy
docker compose run --rm acme-proxy migrate
docker compose up -d
docker compose logs -n 50 acme-proxy
```

`migrate` after the service name replaces the image's default `serve` command
for that one container. A single-container deployment would also migrate as it
starts; running it as a step of its own stops the upgrade on the error, instead
of leaving a server in a restart loop. A split deployment must migrate before
any of its `acme` or `admin` containers start on the new tag — [Docker
Compose, Roles Split](compose_roles.md#upgrading) gives the order. The advice
below applies unchanged, the database backup first of all.

Worth knowing before you do it:

- **Take a backup first** — [Backup & Restore](../operations/backup.md) has
  the command for each backend. Migrations are not reversible, so a downgrade
  means restoring this copy.
- **`db_migration_failed` at startup means the process is not serving.** The
  most likely cause is running an *older* binary against a database a newer one
  has already migrated.
- **Files outside the database are untouched.** The CA key and certificate,
  the upstream account key and its `.kid` sidecar all persist across an
  upgrade — back them up on the same schedule as the database, since the CA key
  is the one thing that cannot be regenerated without redistributing trust.
- **Read the changelog's `Breaking` section first.** Before 1.0.0 the schema is
  the only compatibility guarantee: configuration keys, endpoint names, the
  admin JSON API, log event names and the CLI may all have moved, and every such
  change is listed there. See
  [Compatibility](https://github.com/acme-proxy/acme-proxy/blob/main/CHANGELOG.md#compatibility).
  A renamed key is normally refused by name at startup — the server stops with
  an error naming the replacement rather than coming up looking configured — so
  `acme-proxy filter show` and a `--help` are cheap pre-restart checks.

## From 0.7 to 0.8

0.8 calls what 0.7 called a *profile* an **endpoint**, so that "profile" can
mean an ACME profile (draft-ietf-acme-profiles), and every length of time in
the configuration now carries its unit. The server refuses a configuration
still written for 0.7, naming each old key and its replacement, so the
configuration is caught at startup. Startup cannot see what lives outside the
server and still holds an old URL or name: client configurations, certificates
already issued, dashboards and templates. Work through the list below.

### The configuration

- `[profiles.<name>]` is now `[endpoints.<name>]`, and
  `ACME_PROXY_PROFILES__<NAME>__…` is `ACME_PROXY_ENDPOINTS__<NAME>__…`.
- Every duration key lost its unit from its name and takes a duration with a
  unit: `timeout_ms = 5000` is `timeout = "5s"`. The changelog's `Breaking`
  section has the whole table, and the refusal message carries the converted
  line ready to paste.
- `acme-proxy filter show` loads the configuration exactly as `serve` does, so
  run it with the new binary until it stops refusing, before restarting.

### ACME clients

Every directory URL moves from `/profile/<name>/` to `/endpoint/<name>/`:

```text
0.7: https://acme.example.com/profile/default/directory
0.8: https://acme.example.com/endpoint/default/directory
```

The old URL answers `404`. Certificates already issued keep working; what
breaks is the next renewal of a client still pointed at the old URL. Change the
server URL wherever each client keeps it:

| Client | Where the server URL is kept |
| --- | --- |
| certbot | `server =` in each `/etc/letsencrypt/renewal/<name>.conf` |
| acme.sh | `Le_API=` in each `~/.acme.sh/<domain>/<domain>.conf` (`<domain>_ecc/` for an ECDSA certificate) |
| lego | the `--server` flag of the command that renews |
| Traefik | `certificatesResolvers.<name>.acme.caServer` |
| cert-manager | `spec.acme.server` of the `Issuer` or `ClusterIssuer` |

What happens to the client's **account** depends on its key. The server finds
an account by its key (RFC 8555 §7.3.1): a client that registers again at the
new URL **with the same key** gets its existing account back, with no EAB
credential needed, and carries on. A client that files its accounts under the
server URL may instead create a new key and register a new account, which
means:

- At an endpoint with `eab.enabled`, the new registration needs an EAB
  credential: `acme-proxy eab create --endpoint <name>`.
- A renewal that sends `replaces` (ARI, RFC 9773) naming a certificate issued
  to the old account is refused with `malformed` ("names a certificate
  belonging to another account"), since `replaces` must come from the same
  account. Request that one certificate as a new order rather than a renewal;
  every later renewal is from the new account and succeeds.
- The old account stays, unused. Deactivate it once its certificates have been
  replaced, or leave it to expire with them.

Try one client of each kind against the new URL (certbot `renew --dry-run`, a
staging copy of a Traefik resolver) before changing them all.

### Certificates already issued

The `signer.local_ca.crl_distribution_points` and `ca_issuer_urls` URLs are
written into every certificate a `local_ca` signs, and a certificate cannot be
changed after issuance. If they named this server's own `/profile/<name>/crl`
or `/profile/<name>/ca.pem`, relying parties will keep fetching those paths
until the last such certificate expires, and they now answer `404`:

- Point the two keys at `/endpoint/<name>/…` for certificates issued from now
  on.
- Until the old certificates have expired, rewrite the old paths in the reverse
  proxy in front of the server. With nginx:

  ```nginx
  location ~ ^/profile/([a-z0-9-]+)/(crl|ca\.pem)$ {
      rewrite ^/profile/(.*)$ /endpoint/$1 last;
  }
  ```

  Rewrite only these two paths. A rewrite of every `/profile/…` URL would also
  carry ACME requests, whose signed `url` must equal the URL requested, so they
  would be refused anyway.

### A relay chained to another acme-proxy

A `relay` endpoint whose upstream is another acme-proxy follows that upstream's
URLs once the upstream runs 0.8:

1. Change `signer.relay.directory_url` to the upstream's
   `/endpoint/<name>/directory`.
2. Delete the `.kid` file beside `signer.relay.account_key_path`. It holds the
   account URL under the old path, which no longer answers.
3. Restart. With no `.kid`, startup registers again with the same account key,
   the upstream returns the existing account at its new URL, and the new `.kid`
   is written. `acme-proxy upstream show` confirms it.

### Monitoring, notifications and scripts

- **Metrics**: the `profile` label is `endpoint` on every series. Edit the
  dashboards and alert rules that select on it; the bundled Grafana dashboard
  already is.
- **Logs**: the `profile` field is `endpoint` on every event, and four events
  were renamed (`profile_mounted` is `endpoint_mounted`, and so on). The
  changelog lists them; search your log alerts for `profile`.
- **Notifications**: the `profile_mounted` hook is `endpoint_mounted`, in
  `events` lists and in override file names, and the `profile` variable is
  `endpoint` in every template. A `notify.template_dir` still holding either is
  refused at startup, naming the file. A `custom` notifier reads
  `ACME_NOTIFY_ENDPOINT` where it read `ACME_NOTIFY_PROFILE`.
- **The admin API and the CLI**: `/api/profiles` is `/api/endpoints`, the
  `profile` member and the `?profile=` filter are `endpoint`, and
  `acme-proxy profile …` and `--profile` are `acme-proxy endpoint …` and
  `--endpoint`. An order's `profile` member still exists but now means its ACME
  profile, so a script that read it for the endpoint gets the wrong answer
  rather than an error.
