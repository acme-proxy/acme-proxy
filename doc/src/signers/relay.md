# Relay

The `relay` backend keeps this server answering ACME to its own clients while a
real upstream CA does the signing. It captures internal ACME requests and
fulfils them through an upstream external CA (Let's Encrypt, ZeroSSL, or a
commercial CA).

## How it works

There are **two ACME conversations**, and keeping them apart is the whole trick
to reading this page. `acme-proxy` is the *server* in one and the *client* in
the other. Each has its own account, its own account key, its own order and its
own challenges, and nothing crosses between them.

```mermaid
sequenceDiagram
    autonumber
    participant C as Internal client<br/>(certbot, acme.sh)
    participant P as acme-proxy
    participant U as Upstream CA<br/>(Let's Encrypt)

    Note over C,P: Conversation 1 — acme-proxy is the SERVER.<br/>Client's own account key, client's own order.
    C->>P: newOrder (example.internal)
    P-->>C: 201, order pending
    C->>P: trigger challenge
    P->>C: validate control (http-01 / dns-01 / tls-alpn-01)
    P-->>C: 200, challenge valid — order ready
    C->>P: finalize (CSR)

    Note over P,U: Conversation 2 — acme-proxy is the CLIENT.<br/>Its OWN upstream account key, a SECOND order.
    P-->>C: 200, order processing
    P->>U: newOrder (same identifiers)
    U-->>P: 201, upstream order pending
    alt challenge_strategy = dns01
        P->>P: publish TXT via RFC 2136 + TSIG
    else challenge_strategy = http01
        P->>P: publish token on its own /.well-known route
    else challenge_strategy = bypass
        P->>U: trigger — the upstream already trusts this account
    end
    U->>P: validate (against the proxy's thumbprint)
    P->>U: finalize (the client's CSR, relayed unchanged)
    U-->>P: certificate

    Note over C,P: Back in conversation 1.
    C->>P: poll order
    P-->>C: 200, order valid + certificate URL
```

Two consequences fall straight out of the diagram:

- **The key authorization at the upstream uses the proxy's own thumbprint**,
  never the client's. They are different accounts on different servers, so the
  client could not answer the upstream's challenge even in principle.
- **`finalize` stays `processing` for longer.** Every backend's finalize
  answers `processing` and is signed by the worker, but here conversation 2
  takes as long as the upstream takes, so the client polls for minutes rather
  than for the moment `local_ca` needs — see
  [Core Concepts](../core/concepts.md#order).

## ACME profiles

A relay offers its clients the upstream CA's [ACME
profiles](../features/acme_profiles.md), as the upstream's directory lists them,
and asks the upstream for the one each order was accepted under. A client
naming a profile the upstream does not list is refused with `invalidProfile`;
one naming none leaves the choice to the upstream.

Setting `profile` forces one instead — the way to get only short-lived
certificates from Let's Encrypt, whatever the clients behind this proxy ask
for:

```toml
[signer.relay]
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
profile = "shortlived"
```

The directory then lists that profile alone, and every order is relayed with it.
The worker checks it against the upstream's directory at startup and refuses to
start if the upstream does not advertise it, rather than relaying orders the
upstream would refuse, or — predating profiles — silently issue as something
else.

## Short-lived certificates

A forced short-lived `profile` (above) is the way when the upstream offers one.
An upstream that sets the lifetime from the order instead takes
`leaf_validity`: every upstream order then asks for a `notAfter` that far
ahead, whatever the clients behind this proxy ask for. This is how Google Trust
Services (`pki.goog`) issues short-lived certificates. Its profiles do not set
a lifetime, and it requires an [external account binding](#signerrelayeab):

```toml
[signer.relay]
directory_url = "https://dv.acme-v02.api.pki.goog/directory"
leaf_validity = "7d"

[signer.relay.eab]
kid = "..."
hmac_key = "..."
```

A client's own `notAfter` is sent instead when it is earlier, so a client can
shorten a certificate but never extend it. `notBefore` is never sent. Google
Trust Services accepts 1 to 90 days. Let's Encrypt refuses every order that
carries a `notAfter`, so leave `leaf_validity` unset there and force its
`shortlived` profile instead. An upstream's refusal reaches the client on its
finalize request.

## Challenge strategies

The strategy names the *one* challenge type the proxy answers upstream. A CA
offers several — Let's Encrypt currently poses four — and every type the
strategy does not name is ignored, including ones this server has no
implementation for at all. Nothing falls back: if the upstream authorization
does not offer the type the strategy names, the relay says so and stops, rather
than trying a type it could not finish.

### `dns01`

This is the strategy that can prove a wildcard. The proxy intercepts internal
HTTP-01 or DNS-01 challenges, but to satisfy the external CA, the proxy solves
the external DNS-01 challenge itself. The TXT record it needs is one this server
publishes, and its value uses the thumbprint of the proxy's upstream account
key, *not* the internal client's key.

Two providers can write that record, and `provider` picks one:
[`rfc2136`](#provider-rfc2136-rfc-2136-tsig) sends an `nsupdate` signed with a
TSIG key to any authoritative server that accepts one, and
[`cloudflare`](#provider-cloudflare) calls Cloudflare's DNS API for a zone
Cloudflare's nameservers serve, which accept no DNS update at all.

#### Provider `rfc2136` (RFC 2136 TSIG)

The provider is built on `hickory-proto` and authenticates to the DNS server
with TSIG (Transaction Signature). The update goes to the configured `server`
directly — not through `dns.resolver`, and not through `[proxy]`, because an
update is a DNS packet rather than an HTTP request.

It works against any authoritative server implementing RFC 2136 — BIND,
PowerDNS, Knot, CoreDNS with the `update` plugin — so nothing here is tied to
one cloud vendor's API.

#### Provider `cloudflare`

For a zone served by Cloudflare's own nameservers, which take no DNS update and
know no TSIG key: records there change through the Cloudflare API, and this
provider is that API.

```toml
[signer.relay.dns01]
provider = "cloudflare"

[signer.relay.dns01.cloudflare]
zone = "example.com"
zone_id = "0f4c1c0e97b34a37a9e1a6f0d4b9c2f1"
```

Four differences from `rfc2136` are worth knowing before choosing it:

- **One record is one POST; retracting it is two requests.** Cloudflare names a
  record by an internal id, so a retraction lists the TXT records at the name,
  deletes the id whose content is this challenge's value, and leaves every other
  value at that name alone. Values are still appended and retracted one at a
  time, so a wildcard and its base share a name here exactly as they do under
  `rfc2136`.
- **A publish that was refused but did land is recognised.** A retry of a
  publish whose response was lost in transit can meet a refusal to hold a second
  copy of a record Cloudflare already has. The provider then checks whether its
  own value is at the name and, if it is, counts the record as published —
  because it is, and failing the client's order over a refusal that no longer
  applies would be worse than one extra request.
- **Set `mode = "delay"` under propagation.** The API accepting a record is not
  the edges serving it, and the upstream looks exactly once. See
  [`[signer.relay.dns01.propagation]`](#signerrelaydns01propagation).
- **It is an ordinary outbound HTTPS client**, so `dns.resolver` resolves it and
  `[proxy]` carries it, like the upstream CA itself.

The credential is a scoped **API token** (dashboard: My Profile → API Tokens)
needing only `Zone / DNS / Edit` on the zone named. The legacy global API key is
not supported: it authenticates the whole account, and Cloudflare is phasing it
out. Nothing is contacted at startup — the zone id is configured rather than
looked up, so an API outage cannot stop the server booting. The first issuance
reports the failure instead, and the relay's job retries it.

#### DNS alias mode

By default the record is written at `_acme-challenge.<domain>`, so the update
credential needs write access to every zone an endpoint issues for. Alias mode
moves the record to one name in a zone set aside for it, the way acme.sh's
`--challenge-alias` does. Delegate each domain once with a CNAME, then point
`zone` and `challenge_alias` at the alias zone:

```text
_acme-challenge.www.example.com.  CNAME  _acme-challenge.acme-alias.net.
_acme-challenge.api.example.org.  CNAME  _acme-challenge.acme-alias.net.
```

```toml
[signer.relay.dns01]
challenge_alias = "acme-alias.net."

[signer.relay.dns01.rfc2136]
zone = "acme-alias.net."
```

The CA follows the CNAME itself; nothing changes on its side. Every domain of
the endpoint shares the one record name, which is safe because values are added
and removed one by one. The alias is configured rather than found by following
the CNAME, because this server's resolver need not see what the CA sees, and a
record published at the wrong name invalidates the upstream authorization for
good.

Whichever provider is in use, the alias must lie inside that provider's own
`zone`, checked by the same test every record is checked against. Whoever can
write the alias name can pass `dns-01` for every domain pointing at it. Domains
that must not share that power belong in separate endpoints, each with its own
alias and credential.

On Cloudflare, alias mode is also the way to keep the token's blast radius to
one zone: every domain CNAMEs its `_acme-challenge` name into the alias zone,
and the token is scoped to that zone alone.

### `http01`
The proxy answers the upstream's `http-01` challenge by serving the key
authorization itself, from a route on its own root router at
`/.well-known/acme-challenge/<token>`.

Like `dns01`, the value served is derived from **this proxy's** upstream account
thumbprint, not the internal client's — the two are different accounts on
different servers, so the client cannot answer it even in principle. Unlike
`dns01`, the body is the key authorization *verbatim* rather than its SHA-256
digest (RFC 8555 §8.3 versus §8.4).

This is the opposite direction of [the inbound `http-01`
challenge](../challenges/http_01.md), which is this server *validating* its own
clients. The two share the well-known path and nothing else.

Two constraints are worth knowing before choosing it:

- **It needs a forwarder.** `acme-proxy` does not open a second listener and
  does not bind port 80. The upstream CA fetches
  `http://<identifier>:80/.well-known/acme-challenge/<token>`, so something must
  forward or redirect that path to `acme-proxy` — see [Deploying the http-01
  responder](#deploying-the-http-01-responder) below.
- **It cannot prove a wildcard.** Nothing answers HTTP on the name
  `*.example.com`. An upstream authorization for a wildcard is refused with an
  error naming `dns01`, which is the strategy that can.

There is no `[signer.relay.http01]` table: setting `challenge_strategy =
"http01"` is the whole configuration.

### `bypass`
Used when the upstream CA implicitly trusts the proxy's account (e.g., a
commercial CA with pre-validated domains). The proxy simply tells the upstream
"I have validated this", bypassing external challenges entirely.

This is the one strategy that does not name a type: it triggers whatever the
authorization offers. It prefers a challenge it could have satisfied had it
needed to, since an upstream that validates out of band still decides against
the challenge it was pointed at.

## Deploying the http-01 responder

Only relevant with `challenge_strategy = "http01"`.

The upstream CA fetches on port 80 of each name being issued, so put the
existing web server for that name in front of `acme-proxy` and hand it that one
path. Either shape works — RFC 8555 §8.3 explicitly permits following redirects,
and every real CA does, so the target need not share the name:

```nginx
# nginx, on the name being certified. Proxy it:
location /.well-known/acme-challenge/ {
    proxy_pass http://acme-proxy:3000;
}

# ...or just redirect it, which needs no upstream block:
location /.well-known/acme-challenge/ {
    return 301 http://acme-proxy:3000$request_uri;
}
```

```caddy
# Caddy
handle /.well-known/acme-challenge/* {
    reverse_proxy acme-proxy:3000
}
```

```yaml
# Traefik, as a dynamic-configuration router
http:
  routers:
    acme-challenge:
      rule: "PathPrefix(`/.well-known/acme-challenge/`)"
      service: acme-proxy
      priority: 100
  services:
    acme-proxy:
      loadBalancer:
        servers:
          - url: "http://acme-proxy:3000"
```

The route is mounted on the **root** router, beside `GET /health` — it is not
under an endpoint's `/endpoint/<name>` prefix, carries no filter chain, mints no
nonce, and answers a plain `404` rather than an ACME problem document for an
unknown token. It exists only while some endpoint's signer uses this strategy;
with any other backend the path is not routed at all. A
`http_01_responder_mounted` line at startup confirms it is live.

## Configuration

```toml
[signer]
backend = "relay"

[signer.relay]
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
account_key_path = "upstream_account.key"
contact = ["mailto:admin@example.com"]
challenge_strategy = "bypass"
poll_interval = "2s"
poll_timeout = "5m"
```

### Several relaying endpoints

`[signer]` is a per-endpoint section, so one server can relay to several
upstreams at once — a Let's Encrypt endpoint beside a commercial CA, or one
internal CA per environment. Each endpoint gets its own `[signer.relay]`, and
they must not share an `account_key_path`: two backends over one upstream
account key would overwrite each other's registration, and startup refuses it
by name.

```toml
[endpoints.public.signer]
backend = "relay"
relay.directory_url = "https://acme-v02.api.letsencrypt.org/directory"
relay.account_key_path = "public_account.key"

[endpoints.partner.signer]
backend = "relay"
relay.directory_url = "https://acme.commercial-ca.example/directory"
relay.account_key_path = "partner_account.key"
```

Two endpoints whose `[signer]` sections are byte-for-byte identical share one
backend and one upstream account; anything that differs makes them independent.
See [Endpoints](../core/endpoints.md) for what else an endpoint separates.

### Reference

**`directory_url`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DIRECTORY_URL`*

The upstream ACME server's directory URL.

> **Starting the server registers an account.** The first `acme-proxy serve`
> with this backend configured contacts `directory_url` and performs
> `newAccount` there, writing the assigned account URL to the `.kid` sidecar.
> There is no confirmation step and no dry-run — merely booting a configuration
> that names a production CA creates a real account at it, and account creation
> is itself rate limited (Let's Encrypt allows 10 per IP address per 3 hours).
> Point `directory_url` at a **staging** endpoint
> (`https://acme-staging-v02.api.letsencrypt.org/directory`) while you are still
> working out a configuration, and switch to production only once it is settled.
> Subsequent starts reuse the `.kid` sidecar and do not contact the upstream.

**`account_key_path`** (`String`) — *Default: `"upstream_account.key"` | Env: `ACME_PROXY_SIGNER__RELAY__ACCOUNT_KEY_PATH`*

Path to this proxy's own account key at the upstream CA. If the file is absent,
an ECDSA P-256 key is generated on startup. The assigned `kid` is stored beside
it with a `.kid` extension.

**`contact`** (`Array`) — *Default: `[]` | Env: `ACME_PROXY_SIGNER__RELAY__CONTACT`*

Optional contacts sent with `newAccount` to the upstream CA.

**`challenge_strategy`** (`String`) — *Default: `"bypass"` | Env: `ACME_PROXY_SIGNER__RELAY__CHALLENGE_STRATEGY`*

How the proxy satisfies the upstream's domain-control checks: `bypass` (the
upstream validates nothing), `dns01` (publish the TXT record the upstream asks
for) or `http01` (serve the challenge file from this server's own root router,
which requires a reverse proxy in front of it and cannot prove a wildcard). Any
other value is a startup error.

**`poll_interval`** (`Duration`) — *Default: `"2s"` | Env: `ACME_PROXY_SIGNER__RELAY__POLL_INTERVAL`*

How often to poll an upstream order/authorization while it resolves.

**`poll_timeout`** (`Duration`) — *Default: `"5m"` | Env: `ACME_PROXY_SIGNER__RELAY__POLL_TIMEOUT`*

Total budget for one upstream issuance before the local order is
marked invalid.

**`profile`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__PROFILE`*

The [ACME profile](#acme-profiles) every upstream order asks for, whatever a
client named. Empty relays the upstream's profiles. Must be one the upstream
advertises, or the worker refuses to start.

**`leaf_validity`** (`Duration`) — *Default: `"0s"` | Env: `ACME_PROXY_SIGNER__RELAY__LEAF_VALIDITY`*

The lifetime every upstream order asks for, sent as its `notAfter`, shortened
by a client's earlier one — see [Short-lived
certificates](#short-lived-certificates). `"0s"` sends none and leaves the
lifetime to the upstream. Otherwise it must be between `"1h"` and a century, or
the worker refuses to start.

### `[signer.relay.dns01]`

Only consulted when `challenge_strategy = "dns01"`.

**`provider`** (`String`) — *Default: `"rfc2136"` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__PROVIDER`*

DNS provider used to publish the upstream TXT record: `rfc2136`, which sends an
RFC 2136 update signed with a TSIG key, or `cloudflare`, which calls
Cloudflare's DNS API for a zone on Cloudflare's nameservers. Each reads its own
section below and ignores the other's; an unrecognised value is a **startup
error**.

**`challenge_alias`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CHALLENGE_ALIAS`*

A domain, e.g. `acme-alias.net.`, under which every challenge record is
published as `_acme-challenge.<alias>` — see [DNS alias mode](#dns-alias-mode).
Empty publishes at each domain's own `_acme-challenge` name. The alias must lie
inside the provider's own `zone`; one outside it, a wildcard, or a value that
already starts with `_acme-challenge.` is a **startup error**.

### `[signer.relay.dns01.rfc2136]`

All default to `""` and are required once `provider = "rfc2136"` (the default).

**`server`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__SERVER`*
`host:port` of the nameserver accepting the dynamic update, e.g. `10.0.0.53:53`.
This is the update target, distinct from `dns.resolver`, which governs
*lookups*.

**`zone`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__ZONE`*
The zone the update is sent for, fully qualified with a trailing dot, e.g.
`internal.company.com.`.

**`tsig_key_name`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_NAME`*
Name of the TSIG key the update is signed with.

**`tsig_key_secret`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_SECRET`*
The TSIG shared secret, in **standard** base64 — note this differs from EAB
secrets, which are base64url. A value that is not valid base64 is a **startup
error**, not a runtime one. This key is legitimately long-lived, so unlike a
one-shot EAB credential it belongs in configuration; still prefer the
environment variable over a file on disk.

**`tsig_algorithm`** (`String`) — *Default: `""` (read as `hmac-sha256`) | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_ALGORITHM`*
The TSIG algorithm: `hmac-sha256`, `hmac-sha384` or `hmac-sha512`. Must match
the key as your nameserver defines it.

Records are added and removed by value, so other TXT values at the same name —
another order's for that name, or ones this server did not write — are left
alone. The challenge name must lie inside `zone`; one outside it is refused
before anything is sent.

Updates are sent over UDP and retried over TCP when the response is truncated —
a TSIG-signed update readily exceeds 512 bytes, so the TCP path is a normal
occurrence rather than an edge case.
Only a UDP answer from `server` itself is accepted.

A successful answer counts only when it is TSIG-signed by the configured key,
for this update, within the server's time window (RFC 8945); anything else fails
the update. A refusal is reported as the server sent it, with its TSIG error
explained: `BADKEY` means the server does not know `tsig_key_name` under
`tsig_algorithm`, `BADSIG` that `tsig_key_secret` does not match, and `BADTIME`
that the two clocks disagree.

### `[signer.relay.dns01.cloudflare]`

All three default to `""` and are required once `provider = "cloudflare"`. Each
missing one is a **startup error**, as is an `api_token` or `zone_id` carrying
whitespace or a control character — a secrets-manager template that appends a
newline would otherwise fail at the first issuance instead.

**`api_token`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__API_TOKEN`*

**Sensitive.** A Cloudflare API token, sent as `Authorization: Bearer`. It needs
`Zone / DNS / Edit` on `zone` and nothing else: publishing one challenge TXT
record is the whole of what this server asks of it. The legacy global API key is
not accepted, because it authenticates the whole account. Long-lived, since
every issuance needs it, so it belongs in configuration as the TSIG secret does;
prefer the environment variable over a file on disk.

**`zone`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__ZONE`*

The zone's apex name, e.g. `example.com`. A trailing dot is accepted and
trimmed, since `[signer.relay.dns01.rfc2136]`'s `zone` is spelled with one and
Cloudflare's own UI spells it without. Every challenge name must lie inside it,
and one outside is refused before any request is sent.

**`zone_id`** — *Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__ZONE_ID`*

The zone's identifier, as Cloudflare's zone listing shows it. Configured rather
than looked up from `zone`, so that an unreachable API is not a startup failure
and a zone renamed or transferred under a running server fails with Cloudflare's
own words naming the id, rather than this server guessing which zone was meant.

Records are added and removed by value, as under `rfc2136`, so other TXT values
at the same name are left alone — but through a different shape of request:
Cloudflare identifies a record by an id, so a retraction is a listing followed
by a delete of the ids whose content matches. A POST refused because the record
already exists is checked against the name, and counts as published when this
server's own value is there: that is a retry whose answer was lost, and the
record the CA will look for exists.

Records are published with a 60-second TTL, the shortest Cloudflare allows
outside an Enterprise plan, for the same reason `rfc2136` publishes them with a
short one: a challenge record is wanted for seconds. Each request has its own
10-second budget; the relay's `poll_timeout_secs` still bounds the whole
attempt, and a failed request is reported as the retryable failure the relay's
job already treats it as.

### `[signer.relay.dns01.propagation]`

What the `dns01` strategy waits for between publishing the TXT record and
asking the upstream to validate it. The upstream looks once: a record it cannot
see yet makes the authorization `invalid` for good, which fails the client's
order and, at a public CA, counts against its failed-validation limit.

**`mode`** (`String`) — *Default: `"none"` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__PROPAGATION__MODE`*

`none` triggers the challenge right after the update succeeds, which is right
when the update server is itself what the CA asks. `delay` sleeps `delay`
first, for a provider that accepts an update before serving it — the
`cloudflare` provider always, and an API behind an RFC 2136 bridge — or for
secondaries that lag their primary. Any other value is a startup error.

**`delay`** (`Duration`) — *Default: `"30s"` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__PROPAGATION__DELAY`*

Seconds to wait under `delay`; ignored under `none`. Zero is refused (use
`none`), and so is a value not less than `poll_timeout`, which bounds the
whole relay attempt. The delay runs once for **each name** in the order, so a
multi-name order needs `poll_timeout` above the delay times the number of
names plus the time the upstream takes.

The wait is a fixed delay rather than a poll of a public resolver on purpose. A
CA resolves through the zone's authoritative nameservers itself, while a
recursive resolver answers from whichever one it reached and caches a "no such
record" from a lagging one for the zone's negative TTL — and never sees an
internal or split-horizon zone at all.

### `[signer.relay.eab]`

An upstream External Account Binding credential supplied in configuration
rather than through `acme-proxy upstream register`. Both keys are empty by
default, which means "no configuration-file credential". Read only by
`acme-proxy serve`, and only on a startup that finds no `.kid` sidecar beside
`account_key_path` — see [EAB considerations](#eab-considerations) below for
which of the two mechanisms to prefer.

**`kid`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__EAB__KID`*

The key id the upstream's operator issued alongside the secret.

**`hmac_key`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__EAB__HMAC_KEY`*

**Sensitive.** The shared secret, in base64 — url-safe, unpadded url-safe or
standard are all accepted, the same three forms `acme-proxy upstream register`
takes. A value that decodes as none of them is a **startup error**, as is
setting either key without the other. Prefer the environment variable to a file
on disk, and clear it once registration has succeeded: while it stays non-empty
the server logs a `signer_relay_eab_secret_in_config` warning on every startup.

## EAB considerations
An External Account Binding (EAB) credential is a one-time use token that
authorizes a single `newAccount` request and is useless afterwards —
registration itself only ever runs once, guarded by the `.kid` sidecar that ends
up next to `account_key_path`. There are two ways to supply it:

**The Admin CLI**, registering the proxy with the upstream CA out of band:
```bash
acme-proxy upstream register --endpoint prod --eab-kid "..." --eab-hmac-key-file /path/to/secret
```
The secret may also be piped on stdin. It is never accepted as a command-line
argument, because argv is visible to every user on the host via `ps`. Nothing
about this credential is ever written to disk — only the resulting account `kid`
persists.

`--endpoint` is required whenever the configuration defines more than one
endpoint: `[signer]` is a per-endpoint section, so registering "the upstream"
without saying which one would be registering nothing.

**`[signer.relay.eab]` in configuration**, read by `acme-proxy serve`
itself on the first startup with no `.kid` sidecar yet:
```toml
[signer.relay.eab]
kid = "..."
hmac_key = "..."   # base64: url-safe, unpadded url-safe, or standard
```
This is the trade-off the CLI path exists to avoid: a bootstrap secret sitting
in configuration for the life of the server, in exchange for not needing a
separate imperative step — useful when `config.toml` is already populated by a
secrets manager or a templated deployment. Once registration succeeds, `serve`
logs a `signer_relay_eab_secret_in_config` warning on **every** startup for
as long as `hmac_key` stays non-empty, the same treatment `challenge.bypass` and
`ipam.netbox.insecure_skip_verify` get — clear it out once `acme-proxy
upstream show` confirms a `kid` is stored. Setting `kid` without `hmac_key`, or
vice versa, is a startup error.

If the upstream requires EAB and neither mechanism supplies a working
credential, `acme-proxy serve` fails at startup naming both.

The outbound client validates the upstream's TLS certificate against
`webpki-roots` — unlike `challenge.http_01`, which deliberately does not
validate the responder's certificate. Here the certificate is the only thing
identifying the CA being handed your CSRs.
