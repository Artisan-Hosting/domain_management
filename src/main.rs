//! `ais_domains` -- domain and SSL management for the Artisan Hosting platform.
//!
//! Replaces three manual tools that used to live in this directory (now under
//! `legacy/`): the `certs` acme.sh wrapper, the `issuer` publish script, and
//! the publishing half of `nginx-r2-agent`. The edge half of that agent stays
//! exactly where it is -- this service publishes to R2 in the layout it
//! already reads.
//!
//! Run it as a service (`serve`), or reach for the same code paths by hand
//! the way the old scripts were run: `issue <domain>`, `publish`, `import`.
//!
//! This binary *is* subsystem 1 from the crate root doc -- everything
//! below `Command::Serve` is CLI-only and never touches the gRPC service
//! or (once it exists) the job worker directly. `Command::Serve` is where
//! this process hands off to subsystem 2 ([`grpc::serve`]); the CLI
//! commands exist so an operator can do the same work the API eventually
//! automates, by hand, without a live database or a running service --
//! [`issue_one`]'s own doc comment is explicit about why that matters at
//! 3am. Kept in mind for later: once `force_renew` (the gRPC equivalent of
//! `issue`) is implemented, it should call the same extracted issuance
//! logic this function uses, not duplicate it -- two copies of "should
//! this renew" drifting apart is how a renewal loop starts ignoring rate
//! limits in one of the two places that check for them.

use ais_domains::{acme, auth, config, db, error, grpc, inventory, publish, vhost};
use artisan_middleware::dusa_collection_utils::core::logger::{LogLevel, set_log_level};
use artisan_middleware::dusa_collection_utils::log;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use self::config::{Config, Secrets};
use self::error::Result;

#[derive(Parser, Debug)]
#[command(
    name = "ais_domains",
    version,
    about = "Artisan Hosting domain + SSL management"
)]
struct Cli {
    /// Defaults to /opt/artisan/etc/ais_domains.json.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Credentials file. Defaults to /opt/artisan/etc/ais_domains.env.
    #[arg(long, global = true, value_name = "PATH")]
    env_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the gRPC service and its background workers (the default).
    Serve,

    /// Create or update a Kaelum tenant and point existing domains at it.
    KaelumTenant {
        endpoint_id: String,
        #[arg(long)]
        organization: String,
        #[arg(long)]
        project: String,
        /// A recorded domain of the organization; repeat for more.
        #[arg(long = "host", required = true)]
        hosts: Vec<String>,
        /// Block the tenant (`out_of_credit`, `maintenance`, or a reason). Omit to follow Billing.
        #[arg(long)]
        suspension: Option<String>,
    },

    /// Point `*.<free zone>` at the edge and install the catch-all "nothing here yet" vhost.
    ParkZone {
        #[arg(long)]
        dry_run: bool,
    },

    /// Apply pending database migrations and exit.
    Migrate,

    /// Mint, list or revoke tokens for the REST channel (`rest` in the config).
    ApiToken {
        #[command(subcommand)]
        command: ApiTokenCommand,
    },

    /// Read everything that already exists -- the domain list, the nginx
    /// tree, the certificates on disk -- and write an inventory plus a plan
    /// file to review. Read-only: safe to run against production at any time.
    Scan {
        /// One domain per line, `#` comments allowed -- the file the `certs`
        /// script read.
        #[arg(long, default_value = "/etc/acme-sh/domains.txt")]
        domains_file: PathBuf,

        /// Facts: what exists and what is wrong with it.
        #[arg(long, default_value = "inventory.json")]
        inventory_out: PathBuf,

        /// Decisions: the file you edit, then feed to `apply`.
        #[arg(long, default_value = "plan.json")]
        plan_out: PathBuf,

        /// Resolve each domain and check its records against the edge.
        #[arg(long)]
        check_dns: bool,

        /// Ask Cloudflare whether we already hold a zone for each domain.
        #[arg(long)]
        check_cloudflare: bool,

        /// Portal base URL, for repo names. Without it, suggestions can only
        /// match runner ids, which no domain name contains.
        #[arg(long)]
        portal_url: Option<String>,

        /// Log in to ais_auth as this email to fetch organizations and runners.
        #[arg(long)]
        login: Option<String>,

        /// An existing access token, instead of logging in.
        #[arg(long, env = "ARTISAN_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },

    /// Summarize a plan file without applying it.
    Plan {
        #[command(subcommand)]
        command: PlanCommand,
    },

    /// Apply a reviewed plan: record domains, adopt vhosts, carry findings
    /// over. Idempotent -- running it twice changes nothing the second time.
    Apply {
        #[arg(default_value = "plan.json")]
        file: PathBuf,

        /// Work out every change and print it, write nothing.
        #[arg(long)]
        dry_run: bool,

        /// Allow moving a domain that already belongs to an organization.
        #[arg(long)]
        force_reassign: bool,

        #[arg(long)]
        login: Option<String>,

        #[arg(long, env = "ARTISAN_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },

    /// Move confirmed quarantine entries out of the tree and into the attic.
    /// Nothing is deleted, and the whole run rolls back if nginx then
    /// rejects the tree.
    Clean {
        #[arg(default_value = "plan.json")]
        file: PathBuf,

        /// Actually move things. Without it, this only reports.
        #[arg(long)]
        fix: bool,
    },

    /// Issue (or renew) one domain's certificate pair, the by-hand
    /// equivalent of running the old `certs` script for a single name.
    Issue {
        domain: String,

        /// Issue even if the current certificate is not near expiry.
        #[arg(long)]
        force: bool,
    },

    /// Queue renewals for every active domain whose certificate is due, now
    /// rather than at the next hourly sweep. Only queues: the running
    /// service's worker does the issuing, one domain at a time.
    Renew {
        /// Re-issue every active domain's certificates, due or not. Each one
        /// spends two Let's Encrypt orders.
        #[arg(long)]
        force: bool,
    },

    /// Show every domain's certificates as they are on disk (days left,
    /// staging or production) next to what the database believes, then the
    /// job queue: what is running, and how recent jobs ended.
    Certs {
        /// Write the on-disk expiry into the database where the two disagree.
        #[arg(long)]
        sync: bool,

        /// How many finished jobs to show.
        #[arg(long, default_value_t = 15)]
        jobs: u32,
    },

    /// Stage the nginx tree, test it, and publish a release to R2.
    Publish {
        /// Stage and run `nginx -t`, but upload nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ApiTokenCommand {
    /// Mint a token. It is printed once and only its hash is stored.
    Create {
        /// A unique name for whoever holds the token; recorded as `api:<name>`.
        #[arg(long)]
        name: String,
        /// The one organization (UUID) this token acts in, as an org Admin.
        #[arg(long)]
        org: String,
        /// Comma list of read, write, elevated, publish.
        #[arg(long, default_value = "read,write")]
        scopes: String,
        /// A runner the token may point hostnames at; repeat for more.
        #[arg(long = "runner")]
        runners: Vec<String>,
    },
    /// List tokens (never the tokens themselves).
    List,
    /// Revoke a token by name. Takes effect on its next request.
    Revoke {
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand, Debug)]
enum PlanCommand {
    /// Print what a plan file would do.
    Show {
        #[arg(default_value = "plan.json")]
        file: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    // The dependency tree pulls in both rustls crypto backends (tonic/sqlx
    // want ring, reqwest/rcgen/aws-sdk-s3 want aws-lc-rs), so rustls can't
    // auto-pick a process-wide default and panics on first use without this.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls CryptoProvider");

    set_log_level(LogLevel::Info);

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        log!(LogLevel::Error, "{}", err);
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let config = Config::load(cli.config.as_deref())?;
    let secrets = Secrets::load(cli.env_file.as_deref())?;

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve(config, secrets).await,
        Command::KaelumTenant { endpoint_id, organization, project, hosts, suspension } => {
            let pool = db::connect(&secrets.database_url).await?;
            ais_domains::tenant_source::register(&pool, &endpoint_id, &organization, &project, &hosts, suspension.as_deref())
                .await?;
            log!(LogLevel::Info, "tenant {} registered with {} host(s)", endpoint_id, hosts.len());
            Ok(())
        }
        Command::ParkZone { dry_run } => {
            let pool = db::connect(&secrets.database_url).await?;
            for note in ais_domains::park::park_zone(&config, &secrets, &pool, dry_run).await? {
                log!(LogLevel::Info, "{}", note);
            }
            Ok(())
        }
        Command::Migrate => {
            let pool = db::connect(&secrets.database_url).await?;
            db::migrate(&pool).await?;
            log!(LogLevel::Info, "migrations applied");
            Ok(())
        }
        Command::ApiToken { command } => api_token_command(&secrets, command).await,
        Command::Scan {
            domains_file,
            inventory_out,
            plan_out,
            check_dns,
            check_cloudflare,
            portal_url,
            login,
            token,
        } => {
            scan_command(
                config,
                secrets,
                ScanArgs {
                    domains_file,
                    inventory_out,
                    plan_out,
                    check_dns,
                    check_cloudflare,
                    portal_url,
                    login,
                    token,
                },
            )
            .await
        }
        Command::Plan { command } => match command {
            PlanCommand::Show { file } => {
                let plan = read_plan(&file)?;
                println!("{}", plan.summary());
                Ok(())
            }
        },
        Command::Apply { file, dry_run, force_reassign, login, token } => {
            apply_command(config, secrets, file, dry_run, force_reassign, login, token).await
        }
        Command::Clean { file, fix } => {
            let plan = read_plan(&file)?;
            let report = inventory::attic::quarantine(&config, &plan, !fix).await?;

            for entry in &report.moved {
                log!(LogLevel::Info, "  {} ({})", entry.path, entry.reason);
            }
            for skipped in &report.skipped {
                log!(LogLevel::Info, "  skipped {}", skipped);
            }
            if !fix {
                log!(LogLevel::Info, "report only -- pass --fix to move anything");
            }
            log!(LogLevel::Info, "{}", report.summary());
            Ok(())
        }
        Command::Issue { domain, force } => issue_one(config, secrets, &domain, force).await,
        Command::Renew { force } => {
            let pool = db::connect(&secrets.database_url).await?;
            let queued = ais_domains::worker::enqueue_renewals(&pool, force).await?;
            log!(LogLevel::Info, "queued {} renewal(s); the running service's worker issues them", queued);
            Ok(())
        }
        Command::Certs { sync, jobs } => certs_command(config, secrets, sync, jobs).await,
        Command::Publish { dry_run } => {
            let outcome = publish::publish(&config, &secrets, dry_run).await?;
            log!(
                LogLevel::Info,
                "release {} staged with {} file(s){}",
                outcome.release_id,
                outcome.file_count,
                if outcome.published { ", published" } else { ", not published" }
            );
            Ok(())
        }
    }
}

struct ScanArgs {
    domains_file: PathBuf,
    inventory_out: PathBuf,
    plan_out: PathBuf,
    check_dns: bool,
    check_cloudflare: bool,
    portal_url: Option<String>,
    login: Option<String>,
    token: Option<String>,
}

/// Look at everything, decide nothing.
async fn scan_command(config: Config, secrets: Secrets, args: ScanArgs) -> Result<()> {
    let options = inventory::scan::ScanOptions {
        domains_file: args.domains_file,
        check_dns: args.check_dns,
        check_cloudflare: args.check_cloudflare,
    };

    let inventory_data = inventory::scan::run(&config, &secrets, &options).await?;

    // The catalog is what makes suggestions possible. Not having it is a
    // weaker scan, never a failed one -- ais_auth being down should not stop
    // anyone finding out what is on their own disk.
    let catalog = match credentials(&config, args.token, args.login, false).await {
        Ok(Some((client, creds))) => {
            let mut catalog = client.catalog(&creds.access_token).await.unwrap_or_else(|err| {
                log!(LogLevel::Warn, "could not read organizations from ais_auth: {}", err);
                Default::default()
            });

            if let Some(portal_url) = &args.portal_url {
                match auth::enrich_from_portal(&mut catalog, portal_url, &creds.access_token).await {
                    Ok(count) => log!(LogLevel::Info, "matched {count} repo name(s) from Portal"),
                    Err(err) => log!(LogLevel::Warn, "Portal repo catalog unavailable: {}", err),
                }
            }

            log!(
                LogLevel::Info,
                "catalog: {} organization(s), {} runner(s)",
                catalog.organizations.len(),
                catalog.runners.len()
            );
            catalog
        }
        Ok(None) => {
            log!(
                LogLevel::Warn,
                "no ais_auth credentials given (--login or --token); the plan will have nothing to suggest"
            );
            Default::default()
        }
        Err(err) => {
            log!(LogLevel::Warn, "ais_auth login failed ({}); continuing without a catalog", err);
            Default::default()
        }
    };

    let plan = inventory::plan::from_inventory(&inventory_data, catalog);

    write_json(&args.inventory_out, &serde_json::to_string_pretty(&inventory_data).map_err(|e| {
        error::Error::Invalid(format!("serializing inventory: {e}"))
    })?)?;
    write_json(&args.plan_out, &plan.to_json()?)?;

    log!(LogLevel::Info, "wrote {} and {}", args.inventory_out.display(), args.plan_out.display());
    println!("{}", plan.summary());
    println!("\nEdit {} -- set `assign` per domain, tick any quarantine you want -- then run:\n  ais_domains apply {} --dry-run", args.plan_out.display(), args.plan_out.display());

    Ok(())
}

async fn apply_command(
    config: Config,
    secrets: Secrets,
    file: PathBuf,
    dry_run: bool,
    force_reassign: bool,
    login: Option<String>,
    token: Option<String>,
) -> Result<()> {
    let plan = read_plan(&file)?;

    // Only ask for a password when something in the plan actually needs one.
    let needs_elevation = plan.runner_org_assignments.iter().any(|a| a.apply);
    let auth_pair = credentials(&config, token, login, needs_elevation).await?;

    let pool = db::connect(&secrets.database_url).await?;
    db::migrate(&pool).await?;

    let options = inventory::apply::ApplyOptions { dry_run, force_reassign };
    let report = inventory::apply::apply(
        &pool,
        &config,
        &plan,
        auth_pair.as_ref().map(|(client, creds)| (client, creds)),
        &options,
    )
    .await?;

    inventory::apply::log_report(&report, dry_run);
    Ok(())
}

fn read_plan(path: &PathBuf) -> Result<inventory::plan::Plan> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| error::Error::Invalid(format!("reading {}: {e}", path.display())))?;
    inventory::plan::Plan::load(&raw)
}

fn write_json(path: &PathBuf, contents: &str) -> Result<()> {
    std::fs::write(path, contents)
        .map_err(|e| error::Error::Invalid(format!("writing {}: {e}", path.display())))
}

/// Works out how to talk to ais_auth, asking for as little as possible.
///
/// A token alone is enough to read; anything that writes to ais_auth's own
/// tables costs a password, every run, because that is what `ElevateSession`
/// is for.
async fn credentials(
    config: &Config,
    token: Option<String>,
    login: Option<String>,
    need_elevated: bool,
) -> Result<Option<(auth::AuthClient, auth::Credentials)>> {
    let client = auth::AuthClient::new(&config.auth.grpc_addr)?;

    let mut creds = match (token, &login) {
        (Some(token), _) => auth::Credentials { access_token: token, elevated_token: None },
        (None, Some(email)) => {
            let password = auth::prompt_password(&format!("ais_auth password for {email}: "))?;
            client.login(email, &password).await?
        }
        (None, None) => return Ok(None),
    };

    if need_elevated {
        let who = login.as_deref().unwrap_or("your account");
        let password = auth::prompt_password(&format!(
            "password for {who} again (writing to ais_auth needs an elevated token): "
        ))?;
        creds.elevated_token = Some(client.elevate(&creds.access_token, &password).await?);
    }

    Ok(Some((client, creds)))
}

/// The by-hand issuance path: what running the old `certs` script for a
/// single domain did, without the database or the job queue in the way.
///
/// Deliberately available as a subcommand -- when something is wrong at 3am,
/// being able to issue one certificate without a working database is worth
/// more than tidiness.
async fn issue_one(config: Config, secrets: Secrets, domain: &str, force: bool) -> Result<()> {
    secrets.require(&[
        ("CF_CHALLENGE_TOKEN", &secrets.cf_challenge_token),
    ])?;

    // Skip the work if the certificate on disk is still good, unless told
    // otherwise. Let's Encrypt's rate limits are per registered domain per
    // week, and a renewal loop that ignores them locks everyone out.
    if !force {
        if let Some(not_after) = acme::install::read_expiry(&config, domain, acme::KeyType::Ecc)? {
            let days_left = (not_after - chrono::Utc::now().timestamp()) / 86_400;
            if days_left > config.acme.renew_before_days {
                log!(
                    LogLevel::Info,
                    "{domain}: certificate still valid for {days_left} day(s); use --force to issue anyway"
                );
                return Ok(());
            }
        }
    }

    // The database is optional here (see above), but when it is reachable the
    // domain's row is the truth: adopted domains are CNAME'd at the legacy
    // challenge target, not the per-domain hash, and `ListCertificates` reads
    // expiry from `certificates`, not from disk.
    let row = match lookup_domain(&secrets, domain).await {
        Ok(row) => row,
        Err(err) => {
            log!(LogLevel::Warn, "{domain}: database unavailable, issuing without recording: {err}");
            None
        }
    };
    let challenge_target = row
        .as_ref()
        .map(|(_, d)| d.challenge_target.clone())
        .unwrap_or_else(|| config.challenge_target_for(domain));

    let (installed, snippet_outcome) = match acme::issue_and_install(&config, &secrets, domain, &challenge_target).await {
        Ok(done) => done,
        Err(err) => {
            // Leave the failure where `certs` can show it later -- a rate
            // limit seen once in a terminal is otherwise gone.
            if let Some((pool, d)) = &row {
                let msg = format!("{domain}: issue (cli) failed: {err}");
                if let Err(e) = db::domains::record_renewal_failure(pool, d.id, &msg, 6 * 3600).await {
                    log!(LogLevel::Warn, "{domain}: could not record the failure: {e}");
                }
            }
            return Err(err);
        }
    };

    if let Some((pool, d)) = &row {
        for key_type in acme::KeyType::ALL {
            if let Ok(Some(not_after)) = acme::install::read_expiry(&config, domain, key_type) {
                let renew_after = not_after - config.acme.renew_before_days * 86_400;
                if let Err(err) =
                    db::domains::record_certificate(pool, d.id, key_type.as_str(), not_after, renew_after).await
                {
                    log!(LogLevel::Warn, "{domain}: could not record the {key_type} certificate: {err}");
                }
            }
        }
    }

    log!(
        LogLevel::Info,
        "{domain}: issued {} certificate(s) into {}",
        installed.len(),
        config.cert_dir_for(domain).display()
    );

    // The step that used to be manual: without a snippet linking the pair,
    // the certificate renews forever and nothing serves it.
    match snippet_outcome {
        vhost::snippet::SnippetOutcome::Created(path) => {
            log!(LogLevel::Info, "{domain}: wrote {}", path.display());
            log!(
                LogLevel::Info,
                "{domain}: include it from the vhost with `include {}/{}_cert.conf;`",
                config.tree.snippets_dir,
                config::snippet_slug(domain)
            );
        }
        vhost::snippet::SnippetOutcome::Updated(path) => {
            log!(LogLevel::Info, "{domain}: updated {}", path.display())
        }
        vhost::snippet::SnippetOutcome::Unchanged(path) => {
            log!(LogLevel::Trace, "{domain}: {} already current", path.display())
        }
        vhost::snippet::SnippetOutcome::HandWritten { path, .. } => log!(
            LogLevel::Warn,
            "{domain}: {} was written by hand and has been left alone -- check it points at this certificate",
            path.display()
        ),
    }

    Ok(())
}

/// The domain's row and a pool to write back with, or `None` when no
/// `DATABASE_URL` is configured or the domain is not one this service tracks.
async fn lookup_domain(secrets: &Secrets, domain: &str) -> Result<Option<(sqlx::MySqlPool, db::domains::DomainRow)>> {
    if secrets.database_url.is_empty() {
        return Ok(None);
    }
    let pool = db::connect(&secrets.database_url).await?;
    Ok(db::domains::find_full_by_id_or_fqdn(&pool, domain).await?.map(|row| (pool, row)))
}

async fn certs_command(config: Config, secrets: Secrets, sync: bool, job_limit: u32) -> Result<()> {
    use sqlx::Row;
    use std::collections::{BTreeMap, HashMap};

    secrets.require(&[("DATABASE_URL", &secrets.database_url)])?;
    let pool = db::connect(&secrets.database_url).await?;
    let now = chrono::Utc::now().timestamp();
    let days = |t: i64| (t - now).div_euclid(86_400);

    let domains: Vec<(u64, String, String)> =
        sqlx::query("SELECT id, fqdn, status FROM domains WHERE status <> 'removed' ORDER BY fqdn")
            .fetch_all(&pool)
            .await?
            .into_iter()
            .map(|r| (r.get("id"), r.get("fqdn"), r.get("status")))
            .collect();
    let in_db: HashMap<(u64, String), db::domains::CertRow> = db::domains::list_certificates(&pool, None, 0)
        .await?
        .into_iter()
        .map(|(id, c)| ((id, c.key_type.clone()), c))
        .collect();

    println!("CERTIFICATES  (disk = what nginx serves, db = what the service believes)");
    println!("{:<40} {:<9} {:<4} {:>9} {:>7} {:<10} {:>5}  {}", "DOMAIN", "STATUS", "KEY", "DISK DAYS", "DB DAYS", "ISSUER", "FAILS", "LAST ERROR");
    let mut synced = 0;
    for (id, fqdn, status) in &domains {
        for key_type in acme::KeyType::ALL {
            let disk = acme::install::read_cert(&config, fqdn, key_type).unwrap_or_else(|err| {
                log!(LogLevel::Warn, "{fqdn}: {err}");
                None
            });
            let row = in_db.get(&(*id, key_type.as_str().to_owned()));
            if disk.is_none() && row.is_none() {
                continue;
            }
            let db_after = row.and_then(|c| c.not_after);
            let (disk_days, issuer) = match disk {
                Some((after, staging)) => (days(after).to_string(), if staging { "STAGING" } else { "production" }),
                None => ("missing".to_owned(), "-"),
            };
            let db_days = db_after.map_or("-".to_owned(), |t| days(t).to_string());
            let mismatch = matches!((disk, db_after), (Some((d, _)), Some(b)) if d != b) || (disk.is_some() && db_after.is_none());
            println!(
                "{:<40} {:<9} {:<4} {:>9} {:>7}{} {:<10} {:>5}  {}",
                fqdn,
                status,
                key_type,
                disk_days,
                db_days,
                if mismatch { "*" } else { " " },
                issuer,
                row.map_or(0, |c| c.fail_count),
                flag(row.and_then(|c| c.last_error.as_deref())),
            );
            if sync && mismatch {
                let (not_after, _) = disk.expect("mismatch implies a cert on disk");
                let renew_after = not_after - config.acme.renew_before_days * 86_400;
                db::domains::sync_certificate(&pool, *id, key_type.as_str(), not_after, renew_after).await?;
                synced += 1;
            }
        }
    }
    if sync {
        println!("synced {synced} row(s) from disk");
    } else {
        println!("* = database disagrees with disk; --sync writes the disk value back");
    }

    let job_cols = "SELECT j.id, j.kind, d.fqdn, j.state, j.attempts, j.locked_by, j.last_error, \
                    DATE_FORMAT(j.updated_at, '%Y-%m-%d %H:%i') AS updated \
                    FROM jobs j LEFT JOIN domains d ON d.id = j.domain_id";
    let active = sqlx::query(&format!("{job_cols} WHERE j.state IN ('queued','running') ORDER BY j.id"))
        .fetch_all(&pool)
        .await?;
    let recent = sqlx::query(&format!(
        "{job_cols} WHERE j.state NOT IN ('queued','running') ORDER BY j.updated_at DESC, j.id DESC LIMIT ?"
    ))
    .bind(job_limit)
    .fetch_all(&pool)
    .await?;

    for (title, rows) in [("JOBS IN PROGRESS", &active), ("RECENT JOBS", &recent)] {
        println!("\n{title}");
        if rows.is_empty() {
            println!("  (none)");
            continue;
        }
        println!("{:>6} {:<9} {:<40} {:<20} {:>3} {:<16} {}", "ID", "KIND", "DOMAIN", "STATE", "TRY", "UPDATED", "LAST ERROR");
        let mut by_state: BTreeMap<String, u32> = BTreeMap::new();
        for r in rows.iter() {
            let state: String = r.get("state");
            *by_state.entry(state.clone()).or_default() += 1;
            let locked: Option<String> = r.get("locked_by");
            println!(
                "{:>6} {:<9} {:<40} {:<20} {:>3} {:<16} {}",
                r.get::<u64, _>("id"),
                r.get::<String, _>("kind"),
                r.get::<Option<String>, _>("fqdn").unwrap_or_else(|| "-".into()),
                if state == "running" { format!("running@{}", locked.unwrap_or_default()) } else { state },
                r.get::<i32, _>("attempts"),
                r.get::<Option<String>, _>("updated").unwrap_or_default(),
                flag(r.get::<Option<String>, _>("last_error").as_deref()),
            );
        }
        let summary: Vec<String> = by_state.iter().map(|(s, n)| format!("{n} {s}")).collect();
        println!("  {}", summary.join(", "));
    }
    Ok(())
}

/// An error trimmed to one line, with Let's Encrypt rate limits called out:
/// instant-acme prints the problem type, `urn:ietf:params:acme:error:rateLimited`.
fn flag(err: Option<&str>) -> String {
    let Some(err) = err else { return String::new() };
    let line: String = err.lines().next().unwrap_or("").chars().take(160).collect();
    if err.contains("rateLimited") { format!("RATE LIMITED: {line}") } else { line }
}

async fn serve(config: Config, secrets: Secrets) -> Result<()> {
    secrets.require(&[("DATABASE_URL", &secrets.database_url)])?;

    let pool = db::connect(&secrets.database_url).await?;
    db::migrate(&pool).await?;
    log!(LogLevel::Info, "database ready");

    grpc::serve(config, secrets, pool).await
}

async fn api_token_command(secrets: &Secrets, command: ApiTokenCommand) -> Result<()> {
    use ais_domains::rest::principal::Scopes;
    use db::api_tokens;

    let pool = db::connect(&secrets.database_url).await?;
    match command {
        ApiTokenCommand::Create { name, org, scopes, runners } => {
            let name = name.trim().to_owned();
            if name.is_empty() || name.len() > 64 {
                return Err(error::Error::Config("--name must be 1-64 characters".into()));
            }
            let org = org.trim().to_owned();
            if org.is_empty() || org == "0" {
                return Err(error::Error::Config("--org must name a real organization".into()));
            }
            let scopes = Scopes::parse(&scopes).map_err(error::Error::Config)?;
            if scopes == Scopes::default() {
                return Err(error::Error::Config("--scopes must grant something".into()));
            }

            let token = api_tokens::generate();
            api_tokens::insert(&pool, &name, &api_tokens::hash(&token), &org, scopes, &runners).await?;
            eprintln!("token {name:?} for organization {org} with scopes {}; store it now, it is not shown again:", scopes.to_list());
            println!("{token}");
            Ok(())
        }
        ApiTokenCommand::List => {
            for row in api_tokens::list(&pool).await? {
                let state = if row.revoked_at.is_some() { "revoked" } else { "active" };
                let last_used = row
                    .last_used_at
                    .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| "never".into());
                println!(
                    "{}\t{}\torg={}\tscopes={}\trunners={}\tlast_used={}",
                    row.name,
                    state,
                    row.organization_id,
                    row.scopes,
                    if row.runner_ids.is_empty() { "-".to_owned() } else { row.runner_ids.join(",") },
                    last_used
                );
            }
            Ok(())
        }
        ApiTokenCommand::Revoke { name } => {
            if api_tokens::revoke(&pool, &name).await? {
                log!(LogLevel::Info, "token {name:?} revoked");
                Ok(())
            } else {
                Err(error::Error::Config(format!("no active token named {name:?}")))
            }
        }
    }
}
