# ais_domains

Domain and SSL management for the Artisan Hosting platform: buy a domain (or
bring one), get its DNS right, issue certificates, render an nginx vhost, and
publish the tree the edges serve.

## Which guide do you need?

| You are... | Read |
|---|---|
| **On the server**: checking certificates, editing config, issuing or publishing by hand, adopting the existing nginx tree | [docs/operator.md](docs/operator.md) |
| **Calling the service over gRPC**: Portal, the dashboard, or an admin adding, attaching, buying and managing domains | [docs/admin.md](docs/admin.md) |

The two overlap on purpose in a few places (certificates, publishing),
described from each side.

## How it fits together

One binary, `ais_domains`:

- **`ais_domains serve`** runs the gRPC service (`proto/domains.proto`) and a
  background worker that renews certificates and runs domain purchases.
- **The other subcommands** are operator tools that run once and exit: `certs`,
  `issue`, `renew`, `publish`, `scan`/`apply`/`clean`, and a few more.
  `issue` and `publish` work without the database, for when things are already
  broken.

It writes certificates, cert snippets and vhosts into the nginx tree, then
publishes that tree to R2, where the edge agent picks it up.

## What it replaced

Three manual tools that used to live here are kept, unmodified, in `legacy/`:

| Was | Is now |
|---|---|
| `legacy/certs`: acme.sh loop over `/etc/acme-sh/domains.txt` | `src/acme/` (issuance), `src/dns/` (the `dig` gating) |
| `legacy/issuer`: stage, `nginx -t`, manifest, publish to GCS | `src/publish/` |
| `legacy/nginx-r2-agent`: Go, publishes to R2 and pulls on edges | Publishing side replaced by `src/publish/r2.rs`. **The edge side stays.** |

The edge agent is deliberately untouched, so this service publishes in the
layout it already reads. `tests/manifest_compat.rs` enforces that by running
the original Python manifest code from `legacy/issuer` and comparing the output
byte for byte.

## Where this is up to

**Done:** config and secrets, schema, the Cloudflare DNS and zones client, DNS
probing, ACME issuance (ECDSA P-256 and RSA 4096 over DNS-01 with a challenge
alias), certificate installation, hourly renewal, staging plus `nginx -t` plus
manifest plus R2 publish, the adoption path (scan, findings, plan, apply,
quarantine), vhost attach and freeform vhosts, free-zone addresses, and
purchasing behind a kill switch.

**Not automatic yet:** publishing (run `publish` or call `PublishNow`),
re-checking `PENDING_DNS` domains (call `VerifyDomainNow`), and database
migrations (applied by hand; see the operator guide).

**Not wired yet:** the dashboard still calls some `/v1/domains/*` routes that
Portal does not serve (certificates, DNS records, members, freeform vhosts).
See the Portal API docs for what is exposed.

**Blocked on access to the running systems:**

1. The Go agent's source on the publisher host (`/opt/nginx-r2-agent`). The R2
   key layout in `src/publish/manifest.rs::Keys` is taken from the old shell
   script and *assumed* unchanged. Confirm before turning `shadow_mode` off.
2. Two or three real server blocks from `/mnt/nginx_local`, to base the vhost
   template on.
3. Where a runner's upstream `host:port` per node actually lives, which is
   what vhost rendering needs.
