# DNS Providers

The [relay signer](relay.md)'s `dns01` strategy publishes the TXT record the
upstream CA asks for itself. `signer.relay.dns01.provider` picks how it writes
the record; only that provider's section is read. The set follows certbot's DNS
plugins, without the regional and little-used ones.

| Provider | For | Credential | Tested |
|---|---|---|---|
| [`rfc2136`](#rfc2136) | BIND, PowerDNS, Knot, any RFC 2136 server | TSIG key | end to end, against BIND |
| [`script`](#script) | Anything else: your own script | Whatever it reads | end to end, against BIND |
| [`cloudflare`](#cloudflare) | Zones on Cloudflare | API token | [not yet live](#help-wanted-the-api-providers) |
| [`route53`](#route53) | Amazon Route 53 | IAM access key | [not yet live](#help-wanted-the-api-providers) |
| [`google`](#google) | Google Cloud DNS | Service-account key file | [not yet live](#help-wanted-the-api-providers) |
| [`digitalocean`](#digitalocean) | DigitalOcean DNS | API token | [not yet live](#help-wanted-the-api-providers) |
| [`linode`](#linode) | Linode (Akamai Cloud) DNS | API token | [not yet live](#help-wanted-the-api-providers) |
| [`dnsimple`](#dnsimple) | DNSimple | Account token | [not yet live](#help-wanted-the-api-providers) |
| [`ovh`](#ovh) | OVHcloud | Application key, secret, consumer key | [not yet live](#help-wanted-the-api-providers) |

A host with no provider here — Azure DNS, a registrar, an in-house IPAM — is the
`script` provider's job.

A whole endpoint, relaying to Let's Encrypt's staging CA and proving each name
with a record written through Cloudflare. Every provider below slots in the
same way: change `provider` and replace the last section with that provider's.

```toml
[endpoints.public]
signer.backend = "relay"

[endpoints.public.signer.relay]
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
contact = ["mailto:ops@example.com"]
challenge_strategy = "dns01"

[endpoints.public.signer.relay.dns01]
provider = "cloudflare"

[endpoints.public.signer.relay.dns01.propagation]
mode = "delay"
delay = "30s"

[endpoints.public.signer.relay.dns01.cloudflare]
api_token_file = "/etc/acme-proxy/cloudflare.token"
zone = "example.com"
zone_id = "0123456789abcdef0123456789abcdef"
```

Switch `directory_url` to production once a staging certificate has been
issued. The sections can equally sit under the global `[signer.relay…]`, which
every endpoint inherits.

### Help wanted: the API providers

The seven API providers are new, and **none has yet run against its real
service.** Each was written from its provider's official API reference,
checked against it again, and is tested against a local imitation of that API
— which catches our mistakes, not the provider's surprises. `rfc2136` and
`script` are different: the end-to-end lab runs them against a real BIND and a
real upstream CA.

So if your zone lives at one of these providers, we would love to hear how
it went:

- **Try it against a staging CA first**, such as Let's Encrypt's
  (`https://acme-staging-v02.api.letsencrypt.org/directory`). A provider that
  misbehaves fails the order with the provider's own error message — it only
  ever removes records holding its own challenge value — but a public CA
  counts every failed validation against its rate limits.
- **Then tell us**, on the
  [issue tracker](https://github.com/acme-proxy/acme-proxy/issues): it worked
  (that alone is worth an issue — it moves the provider to tested), or the
  error: the `upstream_relay_failed` and `job_run_retried` lines that carry
  it, the `signer_relay_dns_01_*` lines (run with
  `RUST_LOG=acme_proxy=debug` to see them all), and your
  `[signer.relay.dns01.<provider>]` section with its secrets removed.

## Least privilege

A record name a credential can write is a name it can get a certificate for,
from any CA that validates by `dns-01`. Give each credential the least the
provider allows:

| Provider | Narrowest credential the provider offers |
|---|---|
| `rfc2136` | A TSIG key allowed to update only the challenge TXT records (BIND's `update-policy`) |
| `cloudflare` | An API token with `Zone → DNS → Edit` on one zone |
| `route53` | An IAM policy on one hosted zone (below) |
| `google` | `roles/dns.editor` granted on one managed zone |
| `ovh` | A consumer key whose access rules name one zone (below) |
| `digitalocean` | A token with the `domain` scopes, which reach **every** domain of the account |
| `linode` | A token with `Domains: Read/Write`, which reaches **every** domain of the account |
| `dnsimple` | An account token, which reaches **every** zone of the account |

For the last three, no credential is narrower than the whole account. Use
[alias mode](relay.md#dns-alias-mode) with the alias zone in an account of its
own, holding nothing else: the token can then write only there, and each real
domain delegates its `_acme-challenge` name to it with a CNAME. The same keeps
any provider's credential away from the zones that serve your users.

## What every provider does

- **It writes only in its zone.** Each provider (but `script`) is configured
  with the `zone` it writes in, and a record name outside it is refused before
  anything is sent. So is a `challenge_alias` outside it, at startup.
- **It adds and removes one value.** Several challenges can share one name — a
  wildcard and its base, or every name under [alias
  mode](relay.md#dns-alias-mode) — so a provider never clears a name, and
  removing a value that is not there succeeds. Route 53 and Cloud DNS replace
  the whole record set at once; there the change names the exact set it
  replaces, so two workers writing the same name cannot lose each other's value
  — the loser reads again and retries.
- **A publish it cannot confirm is checked, not assumed.** An answer lost in
  transport, or a refusal other than `401`/`403` (a duplicate, a conflict),
  may hide a record that landed anyway — a retried request whose first answer
  was lost, say. The provider then lists the name: the value there means the
  publish succeeded (`signer_relay_dns_01_record_found` at `debug`); the value
  absent fails the attempt with the API's refusal, and a listing that fails
  too reports both. Credentials refused are reported at once.
- **A retraction finishes before the next publish.** Every provider removes a
  record by its value, and an attempt cut off by the job's timeout hands its
  retraction to the background. The next attempt publishes the same value, so
  it first waits for that retraction to finish rather than racing it.
- **It is configured, not discovered.** Zone ids are configuration, so building
  a provider contacts nothing, and an unreachable API never stops the server
  from starting.
- **Its secrets stay out of logs.** A secret never appears in an error, a log
  line or a URL. Every secret key has a `*_file` sibling that wins when set,
  trimmed of its trailing newline. A secret file readable by its group or by
  others is read anyway, with a warning (`server_secret_file_permissive`; the
  Google key file's is `signer_relay_dns_01_key_permissive`): make it `0600`,
  owned by the server's user.

The HTTP providers dial through `dns.resolver` and
[`[proxy]`](../configuration/reference.md#proxy), verify the API's certificate
against the public roots, and give each request 10 seconds. `rfc2136` and
`script` do neither: one speaks DNS, the other is a local process.

An API accepts a record before its nameservers serve it, so pair every API
provider with a [propagation delay](relay.md#signerrelaydns01propagation):

```toml
[signer.relay.dns01.propagation]
mode = "delay"
delay = "30s"   # 120s or more for Linode
```

A secret read from a file is read when the signer is built. To rotate one,
replace the file and send `SIGHUP`: a `*_file` counts by its contents, so a new
secret at the same path rebuilds the signer, which reads it
([Reload](../operations/reload.md)).

## `rfc2136`

```toml
[signer.relay.dns01.rfc2136]
server = "10.0.0.53:53"
zone = "example.com."
tsig_key_name = "acme-proxy"
tsig_key_secret_file = "/etc/acme-proxy/tsig.secret"
```

With BIND, an `update-policy` in the zone lets that key write only TXT records
at the challenge names, one `name` rule each. BIND takes a wildcard only as the
leftmost label, so `_acme-challenge.*` cannot be granted in one rule; with
[alias mode](relay.md#dns-alias-mode) there is a single name to grant:

```text
update-policy {
    grant acme-proxy name _acme-challenge.www.example.com. TXT;
    grant acme-proxy name _acme-challenge.api.example.com. TXT;
};
```

### `[signer.relay.dns01.rfc2136]`

A dynamic DNS update (RFC 2136) signed with a TSIG key, sent to any
authoritative server that implements it: BIND, PowerDNS, Knot, CoreDNS with
its `update` plugin. The default provider, and the one tied to no vendor.

`server`, `zone`, `tsig_key_name` and a secret (`tsig_key_secret` or
`tsig_key_secret_file`) default to `""` and are required once the provider is
selected; `tsig_algorithm` is optional.

**`server`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__SERVER`*

`host:port` of the nameserver accepting the dynamic update, e.g. `10.0.0.53:53`.
This is the update target, distinct from `dns.resolver`, which governs
*lookups*.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__ZONE`*

The zone the update is sent for, fully qualified with a trailing dot, e.g.
`internal.company.com.`.

**`tsig_key_name`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_NAME`*

Name of the TSIG key the update is signed with.

**`tsig_key_secret`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_SECRET`*

**Sensitive.** The TSIG shared secret, in **standard** base64 — note this
differs from EAB secrets, which are base64url. A value that is not valid base64
is a **startup error**, not a runtime one. This key is legitimately long-lived,
so unlike a one-shot EAB credential it belongs in configuration; still keep it
out of `config.toml`, in the environment variable or `tsig_key_secret_file`.

**`tsig_key_secret_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__RFC2136__TSIG_KEY_SECRET_FILE`*

A file holding the TSIG secret, in the same standard base64; wins over
`tsig_key_secret`.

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

## `script`

Your own script publishes and removes the record — certbot's
`--manual-auth-hook` and `--manual-cleanup-hook` in one. It runs under the
contract every script hook here shares: an **empty environment** apart from
`PATH` and the variables below, so it cannot read this server's own
credentials; a deadline that kills it; and a cap on its output.

It runs once per record and action. Its stdin is one JSON object:

```json
{"action": "upsert", "name": "_acme-challenge.www.example.com.", "value": "LoqXcYV8…"}
```

and the same three arrive as `ACME_PROXY_DNS01_ACTION`, `ACME_PROXY_DNS01_NAME`
and `ACME_PROXY_DNS01_VALUE`. `action` is `upsert` or `delete`; `name` is
absolute, with its trailing dot. Exit `0` for success; any other exit fails the
attempt with the script's first line of output. The script owes what every
provider does: `upsert` adds the value beside any already at the name, `delete`
removes only that value, and either succeeds when there is nothing to do.

This one publishes with `nsupdate`, reading its TSIG key from a file of its
own, since the environment is empty and argv is visible to every process on
the host. It is the script the end-to-end lab runs, with `args = ["<server>"]`:

```sh
#!/bin/sh
set -eu
case "$ACME_PROXY_DNS01_ACTION" in
  upsert) change="update add $ACME_PROXY_DNS01_NAME 60 TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
  delete) change="update delete $ACME_PROXY_DNS01_NAME TXT \"$ACME_PROXY_DNS01_VALUE\"" ;;
  *) echo "unknown action: $ACME_PROXY_DNS01_ACTION"; exit 2 ;;
esac
printf 'server %s\n%s\nsend\n' "$1" "$change" | nsupdate -k /etc/acme-proxy/dns01.key
```

For another host, swap the last line for its CLI or API, keeping the two
rules: add beside what is there, remove only this value.

What else the script can count on, and must cope with:

- **It is executed directly**, not through a shell: it needs its executable bit
  and a shebang, and it runs as the server's user. `PATH` is
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.
- **Runs may overlap.** Two orders, or two worker instances, can publish at the
  same name at once. A script that reads a record set, changes it and writes it
  back must lock, or one run's value is lost.
- **A run past `timeout` is killed** and fails the attempt like a non-zero
  exit; the relay job is retried up to `jobs.max_attempts`. Every run counts
  against `signer.relay.poll_timeout`, the budget of the whole attempt: an
  order for *n* names runs the script up to 2 × *n* times.
- **A failed `delete` is a warning**
  (`signer_relay_dns_01_cleanup_failed`), not a failed order: the value stays
  at the name until removed by hand.
- **Only the first line** of its output is quoted in an error. More than
  1 MiB on stdout or stderr fails the run.
- A key file it reads, like `/etc/acme-proxy/dns01.key` above, should be owned
  by the server's user and mode `0600`.

### `[signer.relay.dns01.script]`

**`script_path`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__SCRIPT_PATH`*

The executable to run. Required when the provider is `script`.

**`args`** (`Array`) — *Default: `[]` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__ARGS`*

The script's arguments, e.g. `["--zone", "example.com"]`; the record travels
on stdin and in the environment, never in argv. In the environment variable,
separate them with commas.

**`timeout`** (`Duration`) — *Default: `"30s"` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__SCRIPT__TIMEOUT`*

How long **one run** may take before it is killed. Must be shorter than
`signer.relay.poll_timeout`, which bounds the whole attempt. That check is on
one run only: an attempt for *n* names runs the script up to 2 × *n* times, so
keep `timeout` × 2 × *n* (for the largest orders you expect) under
`poll_timeout`, or the attempt runs out of budget before its scripts do.

## `cloudflare`

Cloudflare's DNS API, for a zone on Cloudflare's nameservers. Create an **API
token** (My Profile → API Tokens) with `Zone → DNS → Edit` on that zone and
nothing else. The legacy global API key is not supported: it can do anything
in the account.

A publish is one request. Cloudflare refuses a second identical record, so when
a publish is refused this provider checks whether the value is there anyway —
a retried attempt, or a concurrent order — and counts it published if so.

```toml
[signer.relay.dns01.cloudflare]
api_token_file = "/etc/acme-proxy/cloudflare.token"
zone = "example.com"
zone_id = "0123456789abcdef0123456789abcdef"
```

### `[signer.relay.dns01.cloudflare]`

**`api_token`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__API_TOKEN`*

**Sensitive.** The API token.

**`api_token_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__API_TOKEN_FILE`*

A file holding the token; wins over `api_token`.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__ZONE`*

The zone's apex, e.g. `example.com` (a trailing dot is accepted).

**`zone_id`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__CLOUDFLARE__ZONE_ID`*

The zone's id: 32 hexadecimal digits, shown on the zone's Overview page.

## `route53`

Amazon Route 53, with an IAM access key. The key needs only this policy, with
your hosted zone id in place of `Z0123456789ABC`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/Z0123456789ABC"
    },
    {
      "Effect": "Allow",
      "Action": "route53:GetChange",
      "Resource": "arn:aws:route53:::change/*"
    }
  ]
}
```

After each publish the relay waits for Route 53 to report the change `INSYNC` —
usually well under a minute — before the propagation delay. The wait is
`signer.relay.poll_timeout` from when the change was submitted, so an order's
changes, submitted together, share one budget rather than one each. A
submitted batch Route 53 refuses because the set changed underneath is read
again and retried; any other refused batch fails at once. Only static keys
are read: no instance profile, no role assumption, and only the commercial
partition (`route53.amazonaws.com`).

```toml
[signer.relay.dns01.route53]
access_key_id = "AKIAIOSFODNN7EXAMPLE"
secret_access_key_file = "/etc/acme-proxy/route53.secret"
hosted_zone_id = "Z0123456789ABC"
zone = "example.com"
```

### `[signer.relay.dns01.route53]`

**`access_key_id`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__ROUTE53__ACCESS_KEY_ID`*

The access key id.

**`secret_access_key`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__ROUTE53__SECRET_ACCESS_KEY`*

**Sensitive.** The secret access key.

**`secret_access_key_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__ROUTE53__SECRET_ACCESS_KEY_FILE`*

A file holding the secret access key; wins over `secret_access_key`.

**`hosted_zone_id`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__ROUTE53__HOSTED_ZONE_ID`*

The hosted zone's id, e.g. `Z0123456789ABC`; a `/hostedzone/` prefix is
accepted.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__ROUTE53__ZONE`*

The hosted zone's DNS name, e.g. `example.com`.

## `google`

Google Cloud DNS, as a service account. Create the account, grant it
`roles/dns.editor` — which can change records but not create, delete or share
zones — on the managed zone itself rather than the project, and download a
JSON key for it. Cloud DNS grants roles per zone, so the account then reaches
that zone alone. For a custom role instead: the server calls exactly three
methods — `resourceRecordSets.list`, `changes.create` and `changes.get` — so
grant what Google's access-control page lists for those, record-set
create and delete included.

The key file is read and its key checked at startup; nothing is contacted until
a record is first published. Its `token_uri` is ignored: tokens always come
from `https://oauth2.googleapis.com/token`, so a key file cannot send the
account's signed assertion elsewhere. An access token refused mid-life (`401`:
revoked, or the key rotated) is dropped and the request made once more with a
fresh one. After each publish the relay waits for Cloud DNS to report the
change `done`, before the propagation delay, bounded as for `route53`. `done`
means the update was sent to Cloud DNS's nameservers, not that every one of
them serves it yet, so keep a propagation delay here too.

```toml
[signer.relay.dns01.google]
credentials_file = "/etc/acme-proxy/clouddns.json"
project = "my-project"
managed_zone = "example-com"
zone = "example.com"
```

### `[signer.relay.dns01.google]`

**`credentials_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__GOOGLE__CREDENTIALS_FILE`*

**Sensitive file.** The service account's JSON key.

**`project`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__GOOGLE__PROJECT`*

The project id holding the zone.

**`managed_zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__GOOGLE__MANAGED_ZONE`*

The managed zone's *name* in Cloud DNS, e.g. `example-com` — not its DNS name.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__GOOGLE__ZONE`*

The managed zone's DNS name, e.g. `example.com`.

## `digitalocean`

DigitalOcean's DNS, with a personal access token. Give the token the `domain`
scopes it needs (`create`, `read`, `delete`) and nothing else. Those scopes
reach every domain of the account, not one: see [Least
privilege](#least-privilege).

```toml
[signer.relay.dns01.digitalocean]
api_token_file = "/etc/acme-proxy/digitalocean.token"
zone = "example.com"
```

### `[signer.relay.dns01.digitalocean]`

**`api_token`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DIGITALOCEAN__API_TOKEN`*

**Sensitive.** The access token.

**`api_token_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DIGITALOCEAN__API_TOKEN_FILE`*

A file holding the token; wins over `api_token`.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DIGITALOCEAN__ZONE`*

The domain as DigitalOcean lists it, e.g. `example.com`.

## `linode`

Linode's (Akamai Cloud's) DNS, with a personal access token limited to
`Domains: Read/Write`, which reaches every domain of the account (see [Least
privilege](#least-privilege)). A retraction asks Linode for the TXT records at
the challenge name only (an `X-Filter` header), not the whole domain's records.

**Linode is slow.** Its nameservers pick a change up on a schedule — certbot
waits two minutes by default — and its shortest TTL is 300 seconds. Set
`propagation.mode = "delay"` with a `delay` of at least `"120s"`, and raise
`signer.relay.poll_timeout` well above it.

```toml
[signer.relay.dns01.linode]
api_token_file = "/etc/acme-proxy/linode.token"
domain_id = "1234567"
zone = "example.com"

[signer.relay.dns01.propagation]
mode = "delay"
delay = "120s"
```

### `[signer.relay.dns01.linode]`

**`api_token`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__LINODE__API_TOKEN`*

**Sensitive.** The access token.

**`api_token_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__LINODE__API_TOKEN_FILE`*

A file holding the token; wins over `api_token`.

**`domain_id`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__LINODE__DOMAIN_ID`*

The domain's numeric id, from `linode-cli domains list`.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__LINODE__ZONE`*

The domain's name, e.g. `example.com`.

## `dnsimple`

DNSimple's v2 API, with an **account** access token (Account → Access tokens),
not a user token: a user token reaches every account its user belongs to, an
account token only that account. Either reaches every zone of its account (see
[Least privilege](#least-privilege)). `account_id` is the number in the
account's dashboard URL.

```toml
[signer.relay.dns01.dnsimple]
api_token_file = "/etc/acme-proxy/dnsimple.token"
account_id = "12345"
zone = "example.com"
```

### `[signer.relay.dns01.dnsimple]`

**`api_token`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DNSIMPLE__API_TOKEN`*

**Sensitive.** The account token.

**`api_token_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DNSIMPLE__API_TOKEN_FILE`*

A file holding the token; wins over `api_token`.

**`account_id`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DNSIMPLE__ACCOUNT_ID`*

The numeric id of the account the zone belongs to.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__DNSIMPLE__ZONE`*

The zone's name, e.g. `example.com`.

## `ovh`

OVHcloud's API, in three steps, each against your account's region:

| `endpoint` | API | Create the application at |
|---|---|---|
| `ovh-eu` | `https://eu.api.ovh.com/1.0` | `https://eu.api.ovh.com/createApp/` |
| `ovh-ca` | `https://ca.api.ovh.com/1.0` | `https://ca.api.ovh.com/createApp/` |
| `ovh-us` | `https://api.us.ovhcloud.com/1.0` | `https://api.us.ovhcloud.com/createApp/` |

1. **Create an application** at the address for your region. It gives an
   application key and an application secret.
2. **Request a consumer key** limited to your zone, with your application key
   and your zone in place of `example.com`:

   ```sh
   curl -X POST https://eu.api.ovh.com/1.0/auth/credential \
     -H "X-Ovh-Application: $APPLICATION_KEY" \
     -H "Content-Type: application/json" \
     -d '{"accessRules": [
           {"method": "GET",    "path": "/domain/zone/example.com/*"},
           {"method": "POST",   "path": "/domain/zone/example.com/*"},
           {"method": "DELETE", "path": "/domain/zone/example.com/*"}
         ]}'
   ```

   The answer holds a `consumerKey` and a `validationUrl`.
3. **Open the `validationUrl`**, sign in, and choose how long the key lives
   ("Unlimited" for a server). The key does nothing until this is done.

Every request is signed and timed against OVH's own clock, which is read once.
Every change is followed by a zone refresh, without which OVH does not serve it.

```toml
[signer.relay.dns01.ovh]
endpoint = "ovh-eu"
application_key = "7kbG7Bk7S9Nt7ZSV"
application_secret_file = "/etc/acme-proxy/ovh.secret"
consumer_key_file = "/etc/acme-proxy/ovh.consumer"
zone = "example.com"
```

### `[signer.relay.dns01.ovh]`

**`endpoint`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__ENDPOINT`*

`ovh-eu`, `ovh-ca` or `ovh-us`. Any other value is a startup error.

**`application_key`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__APPLICATION_KEY`*

The application key.

**`application_secret`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__APPLICATION_SECRET`*

**Sensitive.** The application secret.

**`application_secret_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__APPLICATION_SECRET_FILE`*

A file holding the application secret; wins over `application_secret`.

**`consumer_key`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__CONSUMER_KEY`*

**Sensitive.** The consumer key.

**`consumer_key_file`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__CONSUMER_KEY_FILE`*

A file holding the consumer key; wins over `consumer_key`.

**`zone`** (`String`) — *Default: `""` | Env: `ACME_PROXY_SIGNER__RELAY__DNS01__OVH__ZONE`*

The zone's name, e.g. `example.com`.
