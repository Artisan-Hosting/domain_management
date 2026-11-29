//! Certificate renewal: a periodic sweep queues a `renew` job for every
//! active domain whose certificate is past `renew_after`, and the job
//! reissues through the same `acme::issue_and_install` core as `ForceRenew`.
//!
//! A failed renewal is not retried by the job loop (see `run_job`): each
//! attempt costs two ACME orders, and Let's Encrypt allows only a handful of
//! failed validations per hostname per hour. Instead the failure pushes the
//! certificate's `renew_after` out by [`RETRY_AFTER_FAILURE_SECS`], and a
//! later sweep queues it again -- roughly 120 tries inside the default
//! 30-day renewal window.

use artisan_middleware::dusa_collection_utils::core::logger::LogLevel;
use artisan_middleware::dusa_collection_utils::log;

use sqlx::MySqlPool;

use super::{Job, JobOutcome, Worker};
use crate::acme::{self, KeyType};
use crate::db::domains as domains_db;
use crate::error::Result;

const RETRY_AFTER_FAILURE_SECS: i64 = 6 * 3600;

/// Queues a `renew` job for every active domain with a certificate due, or,
/// with `force`, for every active domain with a certificate at all. The
/// worker's hourly sweep and the `ais_domains renew` command both call this.
/// `jobs_dedupe` makes it idempotent: a domain that already has a queued or
/// running `renew` job is skipped by `INSERT IGNORE`. Returns how many were
/// queued.
pub async fn enqueue_renewals(pool: &MySqlPool, force: bool) -> Result<u64> {
    let queued = sqlx::query(
        "INSERT IGNORE INTO jobs (kind, domain_id) \
         SELECT DISTINCT 'renew', c.domain_id FROM certificates c JOIN domains d ON d.id = c.domain_id \
         WHERE d.status = 'active' AND (? OR c.renew_after <= NOW())",
    )
    .bind(force)
    .execute(pool)
    .await?
    .rows_affected();

    if queued > 0 {
        log!(LogLevel::Info, "renewal sweep: queued {} certificate renewal(s){}", queued, if force { " (forced)" } else { "" });
    }
    Ok(queued)
}

impl Worker {
    pub(super) async fn run_renew(&self, job: &Job) -> JobOutcome {
        let Some(domain_id) = job.domain_id else {
            return JobOutcome::Failed(format!("job {}: renew job has no domain_id", job.id));
        };
        let domain = match domains_db::find_full(&self.pool, domain_id).await {
            Ok(Some(domain)) => domain,
            Ok(None) => return JobOutcome::Done,
            Err(err) => return JobOutcome::Failed(format!("domain {domain_id}: loading it: {err}")),
        };
        // Removed or parked since the sweep queued it: nothing to renew.
        if domain.status != "active" {
            return JobOutcome::Done;
        }

        if let Err(err) =
            acme::issue_and_install(&self.config, &self.secrets, &domain.fqdn, &domain.challenge_target).await
        {
            let err = format!("{}: renewal failed: {err}", domain.fqdn);
            if let Err(e) =
                domains_db::record_renewal_failure(&self.pool, domain_id, &err, RETRY_AFTER_FAILURE_SECS).await
            {
                log!(LogLevel::Error, "{}: could not record the renewal failure: {}", domain.fqdn, e);
            }
            return JobOutcome::Failed(err);
        }

        for key_type in KeyType::ALL {
            if let Ok(Some(not_after)) = acme::install::read_expiry(&self.config, &domain.fqdn, key_type) {
                let renew_after = not_after - self.config.acme.renew_before_days * 86_400;
                if let Err(err) =
                    domains_db::record_certificate(&self.pool, domain_id, key_type.as_str(), not_after, renew_after)
                        .await
                {
                    log!(LogLevel::Warn, "{}: could not record the {} certificate: {}", domain.fqdn, key_type, err);
                }
            }
        }

        log!(LogLevel::Info, "{}: certificate renewed", domain.fqdn);
        JobOutcome::Done
    }
}
