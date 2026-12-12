# TLS Termination

ACME strictly expects traffic over HTTPS (RFC 8555 §6.1).

While you can place `acme-proxy` behind a reverse proxy (like Nginx, HAProxy, or
Traefik) and let it terminate TLS, `acme-proxy` is fully capable of terminating
TLS itself via the highly secure `rustls` crate.

## Architectural security (Slowloris protection)

Terminating TLS in async frameworks requires care to avoid denial-of-service
vectors. In `acme-proxy`, **handshakes run off the accept path**. When a TCP
connection arrives, a background task spawns the TLS handshake into a bounded
channel. The handshake is strictly bounded by `handshake_timeout`. If this
were done inline, a single stalled client (e.g., a Slowloris attack) could block
every other connection for the length of the timeout.

## Client IP preservation
Under the hood, `acme-proxy` wraps the TLS listener in a `TapIo` struct. This is
load-bearing. Without this wrapper, the Axum HTTP layer would lose visibility
into the underlying TCP socket's peer address once TLS is wrapped around it. By
using `TapIo`, `acme-proxy` ensures that the `allowed_ip` and `reverse_dns`
filters can correctly identify the true client IP, failing closed if it cannot
be determined.

## Configuration

To serve HTTPS directly, configure the `[server.tls]` section.

> **Note:** Setting `server.tls.enabled = true` replaces the cleartext HTTP
> listener entirely. You do not get both HTTP and HTTPS simultaneously.

```toml
[server]
base_url = "https://acme.internal:3000"
bind_address = "[::]:3000"

[server.tls]
enabled = true

# The PEM encoded certificate chain (leaf first) and private key
cert_path = "server.pem"
key_path  = "server.key"

# Budget for one TLS handshake
handshake_timeout = "10s"
```

If `cert_path` or `key_path` files are missing on disk at startup, `acme-proxy`
will **automatically generate a self-signed certificate** for the host specified
in `server.base_url` and write it to disk.

## The web admin listener

`[admin.tls]` is the same mechanism on a second socket: the same
load-or-generate provisioning, the same `TapIo` wrapper preserving the peer
address, the same `0600` on a generated key. Only the defaults differ.

```toml
[admin.tls]
enabled   = true
cert_path = "admin.pem"     # not server.pem
key_path  = "admin.key"
```

The paths are separate on purpose: the two listeners answer to different names
(`admin.base_url` versus `server.base_url`, and a generated certificate takes
its name from whichever applies), and sharing one certificate between them
should be a decision, not an accident. The log lines carry a `listener` field
(`"acme"` or `"admin"`) so certificate churn on one is distinguishable from the
other.

Unlike the ACME listener, TLS here is **not optional once the panel leaves
loopback** — startup refuses that combination outright. See
[Web Admin](../operations/webadmin.md#binding-to-a-real-interface).

## Certificates from an endpoint

A self-signed certificate is enough for a lab, not for clients that verify. With
`[server.tls.acme]`, `acme-proxy` obtains the listener's certificate from one of
its own endpoints and renews it, with no certbot beside it.

```toml
[server]
base_url = "https://acme.int.example.com"

[server.tls]
enabled = true

[server.tls.acme]
endpoint = "public"   # an [endpoints.<name>] of this server
```

Any signer works:

- **`local_ca`**: the listener gets a certificate from the server's own CA,
  trusted wherever that CA is.
- **`relay`**: the order is relayed to the upstream (Let's Encrypt, Google
  Trust Services), which proves control with the relay's own challenge
  strategy. An internal server can get a publicly trusted certificate this way,
  with `dns-01` over RFC 2136 and no inbound access from the internet. See
  [Relay](../signers/relay.md).
- **`custom`**: your script is asked, like for any other order.

`[admin.tls.acme]` does the same for the web admin listener.

### How it works

The process that serves the listener does the work: the `acme` role for the
ACME listener, the `admin` role for the panel. A `worker`-only process does
nothing here. Every check interval, and once at startup, it reads the
certificate at `cert_path` and renews it when any of these holds:

- the file is missing;
- the certificate was not issued by the endpoint: self-signed, or supplied by
  hand;
- the order it came from asked for other names than the configured
  identifiers (what was ordered counts, not the certificate's SANs, which a
  signer may widen);
- it was revoked;
- it has entered its renewal window, the last third of its lifetime. This is
  the window [ARI](renewal_info.md) suggests to clients.

To renew, it generates a new P-256 key and writes it to `<key_path>.next`
(`0600`). It then places an order at the endpoint. That order is an ordinary
order: the worker signs it through the endpoint's signer, and it shows up in
`acme-proxy order list`, the audit trail and the expiry digest. It can be
revoked like any other, and the web admin's overview lists each managed
listener with the serial it is served, the expiry, when renewal starts and the
last failed order. It reads them from the database, so it is right whatever
process renews; a failure that never got as far as an order is only in that
process's log, as `tls_cert_renewal_failed`. Once the order is valid, the
chain replaces `cert_path`, the new key replaces `key_path`, and the next
connection is served the new certificate on the same socket. A process
stopped between those two writes finishes the second one when it next starts,
logged as `tls_key_recovered`.

On a first start with no files, the listener starts on a self-signed
certificate, which is replaced as soon as the worker has signed.

A few rules hold:

- **The key never leaves the host.** It is generated where it is served, and
  it is never written to the database.
- **The order needs no challenge.** Its authorizations are created valid,
  because the configuration that names the identifiers is the authority. The
  endpoint's filter policy is not consulted: it governs ACME clients, and most
  of its rules ask about a client address this order does not have. The
  endpoint still refuses what it would refuse any client: a name that is not a
  DNS name, too many names, or a profile it does not offer. EAB is not
  required.
- **One account per listener.** The order belongs to an account keyed by the
  listener's key, and each renewal rolls that account onto the new key.
  Deactivating that account is final, so the listener drops the key it was
  certifying and starts over with a new key and a new account, which is
  logged as `tls_cert_renewal_failed`. The account is marked as the
  listener's: `account list`, the web admin and `/api/accounts` (`"listener":
  true`) label it, and `account deactivate` and the web admin's button ask
  before deactivating it.
- **A refused order is retried** one `check_interval` after it was placed, and
  each refusal is logged once.
- **With several instances**, each one gets its own certificate (see
  [High availability](../getting_started/high_availability.md)). `cert_path`
  must therefore not be shared between them. Within one instance, the two
  listeners cannot both renew one `cert_path` or `key_path` either: startup
  refuses it.

### Reference

**`endpoint`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SERVER__TLS__ACME__ENDPOINT`, `ACME_PROXY_ADMIN__TLS__ACME__ENDPOINT`*

The `[endpoints.<name>]` that issues the listener's certificate. Empty turns
the feature off. Startup, and a reload, refuse a name that is not mounted, and
refuse a set value while the listener's own `tls.enabled` is `false`.

**`identifiers`** (`Array`) — *Default: `[]` | Env: `ACME_PROXY_SERVER__TLS__ACME__IDENTIFIERS`, `ACME_PROXY_ADMIN__TLS__ACME__IDENTIFIERS`*

The DNS names the certificate is for. Empty means the host of the listener's
base URL (`server.base_url` or `admin.base_url`). IP addresses are refused,
since only `dns` identifiers are issued.

**`profile`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SERVER__TLS__ACME__PROFILE`, `ACME_PROXY_ADMIN__TLS__ACME__PROFILE`*

The [ACME profile](acme_profiles.md) asked of the endpoint's signer. Empty asks
for none, so the signer's default applies. Changing it is not by itself a
reason to renew: the next certificate is ordered with the new profile, when
one of the reasons above comes due.

**`check_interval`** (`Duration`) — *Default: `"1h"` | Env: `ACME_PROXY_SERVER__TLS__ACME__CHECK_INTERVAL`, `ACME_PROXY_ADMIN__TLS__ACME__CHECK_INTERVAL`*

How often the certificate is checked, and how long to wait before trying again
after a refused order. A certificate inside its renewal window is renewed at
the next check, so keep this well under a third of the certificate's lifetime.
Startup, and a reload, refuse a value under `"1m"`.
