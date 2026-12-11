# ais_domains: admin and API guide

For the people and services that call `ais_domains` over the network to buy,
add, attach and manage domains. That is usually Portal, the dashboard, or an
admin acting through them. If you are on the server fixing something by hand,
read [operator.md](operator.md) instead.

The service is `domains.DomainService` in
[`proto/domains.proto`](../proto/domains.proto). That file is the reference
for every field. This guide covers who may call what, and what each call
actually does.

## Connecting

- gRPC on the address in `grpc.bind` (default `0.0.0.0:50055`). Private
  network only: Portal is the public entry point.
- **Mutual TLS is required.** Clients present a certificate signed by the
  platform CA.
- Server reflection is on by default (`grpc.reflection`), so `grpcurl` can
  list and describe the service without the proto file.

## Tokens and roles

Every request carries a token issued by `ais_auth`, and the service checks it
with `ais_auth` itself instead of trusting the caller.

| Token field | What it is | Used for |
|---|---|---|
| `access_token` | The caller's normal session token | Reads, and most ordinary writes |
| `elevated_token` | A short-lived token from `ais_auth`'s `ElevateSession`, after a fresh password check | Anything that spends money or destroys state |

Calls that need an elevated token: `CreateOrder`, `RemoveDomain`,
`AssignDomain`, `ApplyFreeformVhost`, `ConvertVhost`, `DeleteDnsRecord`,
`ForceRenew` and `PublishNow`. `CreateOrder` and `AssignDomain` take both
tokens. A normal token in the `elevated_token` field is refused.

Roles come from `ais_auth`:

- **Super** is the platform operator. Not limited to any organization.
- **Admin** manages their own organization's domains.
- **Other roles** in an organization can read its domains but not change them.

The ownership rules, in the order they are checked:

1. Super may do anything.
2. A caller with no organization owns nothing.
3. A domain that belongs to no organization can only be assigned by Super
   (`AssignDomain`), never claimed by whoever asks first.
4. A domain owned by another organization is refused.
5. For your own organization's domain, when a runner is involved, `ais_auth`
   decides whether you may use that runner. With no runner involved, an Admin
   may manage the record.

List calls (`ListDomains`, `ListCertificates`, `ListInventory`, and so on) are
filtered to the caller's organization. Super can pass `organization_id` to look
at any organization, or leave it empty to see everything.

## Domains

### Sources and statuses

A domain's `source` is how it arrived:

- `PURCHASED`: bought through us, held in our Cloudflare account.
- `BYO`: registered elsewhere, and the owner points DNS at us.
- `IMPORTED`: adopted from the old setup.

Its `status` moves through:

```
PENDING_PAYMENT -> REGISTERING -> PROVISIONING_DNS -> ISSUING -> ACTIVE
                                  PENDING_DNS ----^       (BYO: waiting on the owner's records)
ACTIVE <-> RENEWING        any -> ERROR (see last_error)        REMOVED
```

`last_error` on the domain explains an `ERROR`.

### Adding a domain: `AddDomain`

`AddDomain` takes any hostname and works out what it means:

| The name is... | Outcome | What happens |
|---|---|---|
| already recorded | `LINKED` | Nothing changes. The vhost is written if backends were given. |
| served by the edge's configs but not recorded | `ADOPTED` | Recorded and the vhost left as written. Non-Super callers must own the parent domain. |
| new, under a domain the caller owns | `PROVISIONED` | DNS written through Cloudflare if we hold the zone, plus the vhost if backends were given. Covered by the parent's wildcard certificate, so nothing is issued. |
| anything else | `NEEDS_DNS` | Recorded as `PENDING_DNS`. The response lists the records the owner must create: the `_acme-challenge` CNAME, which also proves they control the name, and the A/AAAA records to the edge. |

A subdomain also falls back to `NEEDS_DNS` if Cloudflare is not configured, the
zone isn't ours, or the write fails. `notes` in the response says why.

DNS is **create-only**. If the name already points somewhere else, nothing is
written and the conflict is reported, because repointing it could take down a
site we can't see. Records are created DNS-only (not proxied), since the edge
terminates TLS with our certificates.

You can add `staging.yours.com` if you own `yours.com`, but not
`x.someone-else.com`.

### Verifying: `VerifyDomainNow`

**Nothing checks a pending domain on a timer yet.** A `PENDING_DNS` domain
stays there until something calls `VerifyDomainNow`. The call:

1. For a BYO domain, checks proof of control first: the `_acme-challenge`
   CNAME pointing at the target `AddDomain` returned. Each claim gets its own
   random target, so a CNAME left over from an earlier claim doesn't count.
   Domains claimed before this change still prove with their
   `_ais-domains-verify` TXT record.
2. Checks that the domain resolves to the edge and that the ACME challenge
   CNAME is in place. Set `skip_edge_check` to skip the first part. Issuance
   only follows the `_acme-challenge` CNAME (DNS-01), so this lets you get the
   certificate (`<fqdn>` and `*.<fqdn>`) before, or without, pointing the name
   itself at the edge. One use is a wildcard that only its subdomains serve.
   Proof of control and the CNAME are still required.
3. If everything checks out and the domain isn't already `ACTIVE`, issues its
   certificate and marks it `ACTIVE`. A failed issuance sets `ERROR` with the
   reason.

Calling it on a healthy `ACTIVE` domain doesn't re-issue anything.

### Watching: `WatchDomain`

A server stream of `DomainEvent`s (status changes, with a message) for one
domain, or every domain the caller can see if `id_or_fqdn` is empty.

### Removing: `RemoveDomain`

Elevated token. A soft delete: the domain becomes `REMOVED`, disappears from
every listing, and keeps its history. Its name stays reserved, so no one else
can claim it immediately.

### Assigning ownership: `AssignDomain`

Attaches a domain to an organization and optionally a runner. This is how
domains adopted with no owner are handed to a customer, and it can be repeated
as organizations change. Assigning an unowned domain is Super-only.

## Serving a site: vhosts

### `AttachDomain` / `DetachDomain`

Connects a domain to a runner's instances. Each backend is a node id and a
port, and becomes `ahpn-<node_id>.ah.internal:<port>`:

```
AttachDomain {
  id_or_fqdn: "artisanhosting.net",
  runner_id:  "ab12cd34",
  backends: [
    { node_id: "2973453917896704", port: 8093 },
    { node_id: "3091229306929152", port: 8093 },
  ],
  extra_names: ["www.artisanhosting.net"],
}
```

More than one backend becomes a load-balanced upstream. Attaching again with a
different set replaces it, which is how scaling out reaches the edge.

Safety, in order:

1. The certificate must already exist. Otherwise the call is refused before
   anything is written.
2. The cert snippet is ensured, then the vhost written.
3. The whole tree is staged and `nginx -t` run. **If it fails, the vhost is
   removed (or the previous one restored exactly) and the error returned.** A
   tree that can't publish blocks every other domain's changes too.

Hand-written vhosts are never replaced. Attaching to one reports what would
have been written and changes nothing.

### Freeform vhosts

For sites that need nginx config the template doesn't produce:

- `ValidateFreeformVhost` lints the submission and runs `nginx -t` with it in
  place. It writes nothing.
- `ApplyFreeformVhost` (elevated) does the same and keeps it if it passes.

### Adopted vhosts

`ListAdoptedVhosts` lists hand-written vhosts from the old setup, and
`GetAdoptedVhostContent` returns one's text so a person can read it before
changing it. `ConvertVhost` (elevated) replaces one with a managed vhost.

## DNS

There are two kinds of records:

- **Managed records** (`Domain.records`) are the service's own edge A/AAAA and
  ACME challenge records. `drifted` means Cloudflare no longer matches what we
  wrote.
- **`ListDnsRecords` / `CreateDnsRecord` / `UpdateDnsRecord` /
  `DeleteDnsRecord`** edit any record in a domain the caller owns, through our
  Cloudflare account. Deleting needs an elevated token.

`InviteDomainMember`, `ListDomainMembers` and `RemoveDomainMember` invite a
person to Cloudflare with access to that one zone only, so customers can manage
DNS for a domain they bought through us themselves.

## Certificates

### How renewal works

Certificates renew themselves while the service is running. Every hour, each
active domain whose certificate is within `acme.renew_before_days` of expiry
(default 30) is queued and renewed. A failed renewal is retried after 6 hours,
which gives about 120 attempts inside the renewal window before expiry.

Each issuance produces two certificates, ECDSA P-256 and RSA 4096, validated
with DNS-01 through a challenge alias zone, so customer zones only ever need
one CNAME.

### `ListCertificates`

Each domain's certificates with `not_after`, `renew_after`, `fail_count` and
`last_error`. `expiring_within_days` narrows it to certificates expiring soon.
Entries carry `domain_id`, not the name. Match them against `ListDomains`, or
use `GetDomain`, which includes its certificates.

These values come from the database. If an operator has issued certificates by
hand on the server, the dates can lag behind until they run
`ais_domains certs --sync`.

### `ForceRenew`

Elevated token, and Super or an Admin of the owning organization. Issues both
key types right away and waits for the result, so it can take a minute or two.

- **One-hour cooldown per domain.** A domain issued less than an hour ago is
  refused with `RESOURCE_EXHAUSTED`. Let's Encrypt limits are shared by every
  tenant on the platform, so one caller must not be able to burn them.
- `key_type` is accepted but ignored: both key types are always issued
  together.
- **Errors come back in the response only.** A failed `ForceRenew` doesn't
  appear in `last_error`, so keep the error you received.
- It does not publish. The new certificate reaches the edges on the next
  publish.

## Publishing to the edges

**Nothing publishes automatically yet.** Attaches, freeform vhosts and new
certificates are written to the tree, but the edges only see them after a
publish.

- `PublishNow` (elevated, Super only) stages the tree, runs `nginx -t`, and
  uploads a release. `dry_run` stops after `nginx -t`.
- `ListReleases` (Super only) shows recent releases.

While the service is in shadow mode, releases upload but the edges keep
serving the previous one. See `publish.shadow_mode` in
[operator.md](operator.md#configuration).

## Free addresses

The free zone (for example `arhst.net`) hands out `<name>.<free zone>`
addresses:

- `CheckFreeName` checks whether a name is available as the customer types.
- `ClaimFreeAddress` records the name for the caller's organization, writes
  its DNS, and attaches it to a runner if backends are given. First come,
  first served.
- `ListReservedNames`, `AddReservedName`, `RemoveReservedName` (Super only)
  manage the names nobody may claim.
- `ProvisionServiceHost` (Super only) creates a platform host for an
  organization, `<svc>-<12 hex of org id>.<free zone>`. Asking again returns
  the same host.
- `ParkZone` (Super only) points `*.<free zone>` at the edge with a "nothing
  here yet" page. Safe to repeat.

## Buying domains

Off unless an operator sets `purchasing.enabled`.

1. `SearchDomains` for browsing. Results are cached, so prices are not
   binding.
2. `QuoteDomain` fetches a live price. Quotes expire (`pricing.quote_ttl_secs`,
   default 10 minutes) and are the only prices an order can use.
3. `CreateOrder` (access and elevated tokens) creates the order and returns a
   Stripe checkout. Submitting the same quote twice returns the existing
   order.
4. After payment, a background job registers the domain with Cloudflare, sets
   up DNS and issues certificates. `GetOrder` / `ListOrders` follow it.

Order states: `AWAITING_PAYMENT`, `PAID`, `REGISTERING`, `COMPLETED`, plus
`REFUNDED` and `FAILED`. `NEEDS_ADMIN` means Cloudflare wants something only a
person can resolve, and the money is held until they do.

Guards:

- `purchasing.orders_per_org_per_day` and `purchasing.monthly_cap_cents`
  limit spend per organization.
- If the registry price has risen past the quote's limit at purchase time,
  the order is refunded instead of bought.
- Only TLDs in `pricing.tld_allowlist` can be bought.

## Inventory

What the operator's `scan` found on the server, available over the API:

- `ListInventory` lists domains known from the old setup and their state,
  filtered to the caller's organization like other listings.
- `ListFindings` (Super only) lists problems the scan found (missing
  certificates, duplicate names, and so on; see
  [operator.md](operator.md#1-scan)).
- `RescanInventory` (Super only) re-runs the scan.

## Errors

The service returns standard gRPC status codes, with the reason in the
message:

| Code | Usually means |
|---|---|
| `UNAUTHENTICATED` | Missing or expired token |
| `PERMISSION_DENIED` | Wrong role, someone else's domain, an unowned domain, or a normal token where an elevated one is needed. The message says which. |
| `NOT_FOUND` | No such domain, order or record |
| `RESOURCE_EXHAUSTED` | A cooldown or cap: `ForceRenew` within the hour, or the organization's purchasing cap |
| `INVALID_ARGUMENT` | The request can't be done as asked, for example attaching before a certificate exists, or a malformed hostname |
| `FAILED_PRECONDITION` | A feature is switched off (purchasing, free addresses), the name isn't registrable, or a quote was already used |
| `UNAVAILABLE` | A service this one depends on (such as `ais_auth`) could not be reached. Safe to retry. |
| `INTERNAL` | A failure on our side, including Let's Encrypt and Cloudflare errors. The message includes the upstream error. |

## REST channel

For a trusted integration that should not hold an `ais_auth` session, the
service can also serve the same RPCs as JSON over HTTPS. It is off unless
`rest.enabled` is set. The handlers are the same ones gRPC serves, so the
domain, DNS and certificate behaviour described above is identical.

### Turning it on

The migration `migrations/0011_api_tokens.sql` must be applied first. Then add
a `rest` block to `ais_domains.json`:

```json
"rest": {
  "enabled": true,
  "bind": "10.2.0.5:8444",
  "allowed_ips": ["10.2.0.9"],
  "tls_cert": "",
  "tls_key": "",
  "request_timeout_secs": 900
}
```

| Setting | Meaning |
|---|---|
| `bind` | The address to listen on. Use the one private interface the integration reaches, not `0.0.0.0`. |
| `allowed_ips` | Exact IPs or CIDRs. This is checked against the TCP peer address, before the TLS handshake and again on every request. `X-Forwarded-For` and similar headers are ignored. If the list is empty the service refuses to start. |
| `tls_cert`, `tls_key` | PEM files. If empty, the gRPC server's own (`MTLS_CERT_PATH`, `MTLS_KEY_PATH`) are used. No client certificate is asked for: the bearer token is the credential. |
| `plaintext` | Serves plain HTTP. Only allowed when `bind` is a loopback address. |
| `request_timeout_secs` | The per-request limit. `VerifyDomainNow` and `ForceRenew` issue certificates inside the request and can take minutes, so clients need a long timeout too. |

### Tokens

Tokens are minted by this service and stored only as a SHA-256 hash:

```
ais_domains api-token create --name my-tool --org <organization uuid> --scopes read,write
ais_domains api-token list
ais_domains api-token revoke --name my-tool
```

`create` prints the token (`aisd_...`) once. Every token is pinned to one
organization and acts there as an org Admin, with these limits:

| Scope | Allows |
|---|---|
| `read` | `Get*`, `List*`, `SearchDomains`, `QuoteDomain`, `CheckFreeName`, `ValidateFreeformVhost` |
| `write` | Every other method below. Org checks apply exactly as for a gRPC Admin. |
| `elevated` | Stands in for the elevated token. Needed for `RemoveDomain`, `ForceRenew`, `DeleteDnsRecord`, `ApplyFreeformVhost`, `ConvertVhost` and moving a domain between organizations. |
| `publish` | `PublishNow` and `ListReleases`. A release ships the whole tree for every organization. |

`--runner <id>` (repeatable) lists the runners the token may point hostnames
at. Without one, calls that name a `runner_id` are refused. A revoked token
stops working on its next request.

### Calling it

```
curl --cacert ca.pem -H "Authorization: Bearer aisd_..." \
     -d '{"fqdn": "shop.example.com"}' https://10.2.0.5:8444/v1/AddDomain
```

Every method is `POST /v1/<RpcName>`. The body is the gRPC request message as
JSON, and the response is the gRPC response message as JSON.

- Field names are as written in `proto/domains.proto` (snake_case).
- Omitted fields take their defaults.
- Enums are their numbers.
- `access_token` and `elevated_token` are ignored if sent.
- `GET /healthz` answers `ok` to allowed peers without a token.

**Served:** `SearchDomains`, `QuoteDomain`, `GetOrder`, `ListOrders`,
`AddDomain`, `GetDomain`, `ListDomains`, `RemoveDomain`, `VerifyDomainNow`,
`AttachDomain`, `DetachDomain`, `ValidateFreeformVhost`, `ApplyFreeformVhost`,
`InviteDomainMember`, `ListDomainMembers`, `RemoveDomainMember`,
`ListDnsRecords`, `CreateDnsRecord`, `UpdateDnsRecord`, `DeleteDnsRecord`,
`AssignDomain`, `ListAdoptedVhosts`, `GetAdoptedVhostContent`, `ConvertVhost`,
`ListCertificates`, `ForceRenew`, `PublishNow`, `ListReleases`,
`CheckFreeName`, `ClaimFreeAddress`.

**Not served:**
- `WatchDomain`, because it streams. Poll `GetDomain` instead.
- `CreateOrder`, because it spends money.
- The Super-only operator calls.

Errors come back as `{"code": "...", "message": "..."}`. The HTTP status for
each code:

| Code | HTTP |
|---|---|
| `InvalidArgument` | 400 |
| `Unauthenticated` | 401 |
| `PermissionDenied` | 403 (wrong address, scope or organization) |
| `NotFound` | 404 |
| `FailedPrecondition`, `AlreadyExists` | 409 |
| `ResourceExhausted` | 429 |
| `Unavailable` | 503 |
| `DeadlineExceeded` | 504 |
| anything else | 500 |

Every call that can change state is written to `audit_log`:
- **actor:** `api:<name>`;
- **organization:** the token's organization;
- **action:** the method;
- **target:** the domain named in the body;
- **detail:** the client IP and HTTP status.
