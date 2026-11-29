# ais_domains: operator guide

For the person logged in to the publisher host who needs to see what the
service is doing, fix a certificate, change config, or tidy the nginx tree.
If you are calling the service over the network, read [admin.md](admin.md)
instead.

Everything here is the `ais_domains` binary and the files it reads. Each CLI
command does one job and exits. Only `serve` keeps running.

## Where things live

| What | Where |
|---|---|
| Binary | `/opt/artisan/bin/ais_domains` |
| Config | `/opt/artisan/etc/ais_domains.json` (see `ais_domains.json.example`); override with `--config` |
| Credentials | `/opt/artisan/etc/ais_domains.env`, mode 0600; override with `--env-file` |
| ACME account | `acme.account_key_path`; the staging account is the same path with `.staging` appended |
| systemd unit | `ais_domains.service`, which runs `ais_domains serve` |
| Logs | `/var/log/ais_domains.log` and `/var/log/ais_domains_error.log` (set by the unit) |
| nginx tree | `tree.root` (default `/mnt/nginx_local`) |
| Certificates | `<tree.root>/certs/_.<domain>/{ecc,rsa}.{pem,key}` |
| Cert snippets | `<tree.root>/snippets/<zone>_cert.conf` |
| Vhosts | `<tree.root>/sites-enabled/<name>` |
| Staging, releases, attic | `tree.work_root` (default `/opt/nginx-publisher`) |

Every CLI command reads the same config and credentials files as the service.
**If the config file is missing, the command runs on built-in defaults**, and
the default is Let's Encrypt staging. The command logs a warning when that
happens. Look for `not found; running on built-in defaults` in the output.

## Configuration

The config is JSON with `//` and `/* */` comments allowed. Unknown keys are an
error, so a misspelled setting fails at startup and is never ignored.

**The service reads its config only at startup.** After any edit, run
`systemctl restart ais_domains`. CLI commands read the file fresh on every run.

Settings that change behaviour in ways you will notice:

| Setting | Default | Effect |
|---|---|---|
| `acme.staging` | `true` | `true` issues from Let's Encrypt **staging**, which browsers do not trust. Set it to `false` only after a staging issuance has worked end to end. |
| `acme.renew_before_days` | `30` | A certificate is due for renewal this many days before it expires. |
| `publish.shadow_mode` | `true` | Releases are uploaded, but the `latest` pointer is left alone, so the edges ignore them. |
| `purchasing.enabled` | `false` | Kill switch. Nothing can be bought until this is on. |
| `dns.edge_ipv4` / `edge_ipv6` | empty | The IPs a domain must resolve to before issuance is attempted. Empty disables the check. |

Credentials go in the env file only, as `KEY=value` lines. Process
environment variables override the file. The file accepts the old
`/etc/acme-sh/cloudflare.env` format as is (`CF_Token`, `CF_Account_ID`).

| Variable | Used for |
|---|---|
| `DATABASE_URL` | MySQL/MariaDB. Required for `serve`, `renew`, `certs`, `apply`. Optional for `issue`. |
| `CF_CHALLENGE_TOKEN` | DNS edit on the ACME alias zone only. Used by every issuance. |
| `CF_ZONES_TOKEN` | Zone and DNS edit across the account: edge records, new zones |
| `CF_REGISTRAR_TOKEN` | Domain purchases. The only credential that can spend money. |
| `CF_MEMBERS_TOKEN` | Cloudflare member invites |
| `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | Publishing releases |
| `MTLS_CERT_PATH`, `MTLS_KEY_PATH`, `MTLS_CA_PATH` | gRPC server TLS. Defaults are under `/etc/artisan/tls/`. |

### Database migrations

`ais_domains migrate` currently does nothing: running migrations from the
binary is switched off in `src/db/mod.rs`. Apply new files from `migrations/`
by hand, in order:

```sh
mariadb <db> < migrations/0008_whatever.sql
```

## What runs on its own, and what doesn't

While `serve` is running, a background worker:

- **queues certificate renewals every hour** for every active domain whose
  certificate is past its `renew_after` time, then issues them one at a
  time. A failed renewal is not retried right away. It pushes that
  certificate's next attempt back 6 hours, because each attempt spends two
  Let's Encrypt orders.
- **runs domain purchase jobs** (`register`) through payment and registration.

Nothing else happens automatically yet:

- **Publishing is manual.** Certificates, vhosts and snippets only reach the
  edges when someone runs `ais_domains publish` or calls `PublishNow`.
- **DNS verification is on demand.** A domain waiting on its owner's DNS
  (`pending_dns`) stays there until `VerifyDomainNow` is called.
  `dns.verify_interval_secs` and `dns.reconcile_interval_secs` are read from
  config but nothing uses them yet.

## Commands

| Command | Needs the database | What it does |
|---|---|---|
| `serve` | yes | Runs the gRPC service and the background worker. This is the default when no command is given. |
| `certs` | yes | Shows certificate state and the job queue. See below. |
| `issue <domain>` | no | Issues one domain's certificate pair right now. |
| `renew` | yes | Queues renewals for the worker. |
| `publish` | no | Stages the tree, runs `nginx -t`, uploads a release. |
| `scan` | no | Read-only survey of the tree and `domains.txt`. Writes `inventory.json` and `plan.json`. |
| `plan show` | no | Summarizes a plan file. |
| `apply` | yes | Records what a reviewed plan says. |
| `clean` | no | Moves confirmed junk out of the tree into the attic. |
| `park-zone` | yes | Points `*.<free zone>` at the edge and installs the catch-all vhost. |
| `kaelum-tenant` | yes | Creates or updates a Kaelum tenant and points domains at it. |
| `migrate` | yes | Currently a no-op (see above). |

All commands accept `--config` and `--env-file`. `ais_domains <command>
--help` lists every flag.

`issue` and `publish` work without a database on purpose. When something is
broken at 3am, issuing one certificate or pushing the tree should not depend on
MySQL being up.

### `certs`: what state are certificates and jobs in?

```sh
ais_domains certs              # look
ais_domains certs --sync       # also copy on-disk expiry dates into the database
ais_domains certs --jobs 50    # show more finished jobs
```

The first table has one row per domain and key type:

| Column | Meaning |
|---|---|
| `DISK DAYS` | Days left on the certificate file nginx actually serves. `missing` if there is no file. |
| `DB DAYS` | Days left according to the database, which is what `ListCertificates` and renewal scheduling use. |
| `*` | Disk and database disagree. `--sync` writes the disk value into the database. |
| `ISSUER` | `production`, or `STAGING` for a certificate browsers will reject |
| `FAILS`, `LAST ERROR` | Failed issuance attempts since the last success, and the latest error. Rate limits are labelled `RATE LIMITED`. |

`--sync` corrects only the dates. It leaves the failure count and last error
alone, and doesn't count as an issuance for `ForceRenew`'s one-hour cooldown.

Domains served by a parent's wildcard certificate (for example
`staging.example.com` under `example.com`) have no certificate of their own and
show as `missing`. That is expected.

The second part lists **jobs in progress** (queued, or running and which worker
holds them) and the most recent **finished jobs** with their errors. This is
where a renewal or purchase that failed in the background shows up.

### `issue`: one certificate, now

```sh
ais_domains issue example.com            # only if within renew_before_days of expiry
ais_domains issue example.com --force    # regardless
```

- Issues both key types (ECDSA P-256 and RSA 4096), writes all four files
  together, and creates the zone's cert snippet if it doesn't exist.
- With a database configured, it uses the challenge target stored for the
  domain, records the new expiry on success, and records the error on failure
  so `certs` shows it later. Without a database it computes the challenge
  target, which is wrong for domains adopted from `domains.txt`.
- It does not publish. Run `publish` afterwards to get the certificate to the
  edges.

### `renew`: queue renewals for the worker

```sh
ais_domains renew          # every active domain that is due
ais_domains renew --force  # every active domain, due or not
```

`renew` only adds jobs to the queue. The running service issues them one at a
time. If `serve` is not running, or is an older build without the `renew` job
type, nothing gets issued. Watch progress with `certs`.

`--force` costs two Let's Encrypt orders per domain. To fix a handful of
domains, use `issue --force` on each one instead.

### `publish`

```sh
ais_domains publish --dry-run   # stage and nginx -t, upload nothing
ais_domains publish
```

Copies the tree into a staging directory, runs `nginx -t` against it, builds
the manifest the edge agent reads, and uploads a release to R2. In
`shadow_mode` the release is uploaded but the edges keep serving the previous
one.

## Certificate snippets

A vhost never names its certificate directly. It includes the zone's snippet:

```nginx
include snippets/artisanhosting_cert.conf;
```

The snippet holds the four lines that link the ECDSA and RSA pair, written as
paths on the edge (`/etc/nginx/certs/_.<domain>/...`). Issuance writes the
snippet if it is missing, because a certificate that renews without a snippet
is never served.

**Hand-written snippets are never overwritten.** A snippet without this
service's header is left exactly as it is, and issuance says so in its output.

## Adopting the existing tree

The first-time path for bringing the old setup (`domains.txt`, hand-written
vhosts, untracked certificate directories) under management. It is safe to
repeat.

### 1. Scan

```sh
ais_domains scan \
  --domains-file /etc/acme-sh/domains.txt \
  --check-dns \
  --login you@artisanhosting.net \
  --portal-url https://api.artisanhosting.net
```

Read-only and safe against production. It writes:

- **`inventory.json`**: the facts. Every config file (followed through
  `include`, so only what is live), every server block, every certificate with
  its real names and expiry, every line of `domains.txt`.
- **`plan.json`**: the decisions, which you edit.

`--login` (or `ARTISAN_TOKEN`) fetches organizations and runners so the plan
can suggest owners. `--portal-url` adds repo names, without which suggestions
can only match runner ids. Both are optional.

Findings the scan reports:

| Finding | Means |
|---|---|
| `vhost_only` | Served over TLS but not in `domains.txt`, so it was never being renewed |
| `vhost_without_cert` | A vhost pointing at a certificate that isn't there. Usually already an outage. |
| `cert_name_mismatch` | The certificate doesn't cover the name being served |
| `duplicate_server_name` | Two files claim one hostname, and nginx silently uses whichever loads first |
| `cert_expired` / `cert_expiring` | Past expiry, or inside `renew_before_days` |
| `key_permissions` | A private key readable by more than its owner |
| `cert_without_snippet` | A certificate no snippet links, so nothing serves it |
| `cert_without_vhost` | A certificate directory nothing serves |
| `domains_txt_only` | Renewed for years, served by nothing |
| `unreferenced_config` | A `.conf` no `include` reaches, so none of it is live |
| `unparsed_file` | The scanner couldn't interpret it and left it alone |
| `cert_unreadable` | An empty or half-copied certificate directory |
| `dns_mismatch`, `missing_challenge_cname` | Only with `--check-dns` |

### 2. Decide

Edit `plan.json`. For each domain, `suggested` is the scanner's guess and its
reason, and `assign` is what will actually happen. Set `action` to `skip` to
leave a domain alone. Set `confirm: true` on any quarantine entry you want
moved. `//` comments are allowed.

Domains are keyed by the name a certificate is issued for, not the
registrable domain, so `shop.example.com` and `blog.example.com` on one zone
stay separate records that can belong to different customers.
`organization_id` can stay `null` indefinitely. An admin can assign it later
with `AssignDomain`.

A subdomain served by its parent's wildcard certificate gets its own record
with a `parent` link. It inherits the parent's certificate and is skipped by
the renewal checks.

### 3. Apply

```sh
ais_domains apply plan.json --dry-run
ais_domains apply plan.json
```

Idempotent. A domain that already belongs to an organization is never moved
without `--force-reassign`. Certificates are recorded with the expiry read
off disk, so adopting a working setup doesn't queue a renewal for everything.
`runner_org_assignments` in the plan fix `ais_auth`'s runner-to-organization
table. That writes to another service, so it asks for your password.

### 4. Tidy

```sh
ais_domains clean plan.json        # report only
ais_domains clean plan.json --fix  # move confirmed entries
```

Nothing is deleted. Confirmed entries move to
`<work_root>/attic/<timestamp>/` with their original paths and a
`manifest.json` saying why. `nginx -t` then runs on the result, and **if it
fails, every move is rolled back**. Duplicate names and certificate mismatches
are reported but never fixed automatically.

## Troubleshooting

### New certificates are still staging

1. Is the process reading the config you edited? Check that `ExecStart` in
   `systemctl cat ais_domains` points at it (or passes `--config`), and that
   the service was restarted after the edit. CLI commands read
   `/opt/artisan/etc/ais_domains.json` unless you pass `--config`.
2. Is the production account file actually a staging account?

   ```sh
   grep -o '"directory":"[^"]*"' /opt/artisan/etc/ais_domains_acme.key
   ```

   The service refuses to issue with an account registered on the wrong
   server and says which file to move aside. A new account is created on the
   next issuance.
3. Every issuance logs `acme: using <directory> with the account in <file>`.
   Check the log for which server it actually used.

### Certificate dates in the database are wrong

Run `ais_domains certs`. Rows marked `*` disagree with the file on disk.
`ais_domains certs --sync` corrects them. Older builds of `issue` didn't record
to the database, so certificates issued that way are the usual cause.

### Renewals aren't happening

Run `ais_domains certs` and check:

- **Jobs in progress:** renew jobs stuck `queued` usually mean `serve` isn't
  running.
- **Recent jobs:** `unknown kind "renew"` means the running service is an
  older build. Redeploy and run `renew` again.
- **`LAST ERROR`** on the certificate row. A failure pushes the next attempt
  back 6 hours.

### Rate limited

Errors labelled `RATE LIMITED` in `certs` come from Let's Encrypt. Production
limits are per registered domain per week, and they're shared by every
hostname under that domain. Stop retrying, because each attempt counts against
the limit. The error text says which limit you hit and usually when it resets.
Staging limits are much looser, which is one more reason to test there first.

### Check a certificate file directly

```sh
openssl x509 -in <tree.root>/certs/_.example.com/ecc.pem -noout -issuer -enddate
```

A staging certificate's issuer contains `(STAGING)`. To see what a site is
actually serving:

```sh
echo | openssl s_client -connect example.com:443 -servername example.com 2>/dev/null \
  | openssl x509 -noout -issuer -enddate
```
