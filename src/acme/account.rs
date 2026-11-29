//! The ACME account.
//!
//! One account, reused for every issuance, stored as credentials JSON on
//! disk. Losing it is not fatal (a new one is created on the next run), but
//! it does reset the account's rate-limit standing with Let's Encrypt, so the
//! file is written 0600 and kept.

use artisan_middleware::dusa_collection_utils::core::logger::LogLevel;
use artisan_middleware::dusa_collection_utils::log;
use instant_acme::{Account, AccountCredentials, NewAccount};
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::error::{Error, Result};

/// Loads the stored account, or registers a new one and stores it.
///
/// Staging and production credentials are kept in separate files: they are
/// not interchangeable, and pointing a production issuance at a staging
/// account produces certificates no browser trusts.
pub async fn load_or_create(config: &Config) -> Result<Account> {
    let path = credentials_path(config);
    let directory = config.acme_directory_url().to_owned();

    if path.exists() {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| Error::Acme(format!("reading {}: {e}", path.display())))?;
        // A stored account carries its own directory, and instant-acme uses
        // it over the one we would pass: a staging account sitting at the
        // production path keeps issuing staging certificates no matter what
        // `acme.staging` says. Refuse rather than do that silently.
        let stored: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| Error::Acme(format!("parsing {}: {e}", path.display())))?;
        if let Some(stored_dir) = stored.get("directory").and_then(|d| d.as_str()) {
            if stored_dir != directory {
                return Err(Error::Acme(format!(
                    "{} is an account on {stored_dir}, but acme.staging = {} wants {directory}; \
                     move that file aside and a new account is created on the next issuance",
                    path.display(),
                    config.acme.staging
                )));
            }
        }
        let credentials: AccountCredentials = serde_json::from_value(stored)
            .map_err(|e| Error::Acme(format!("parsing {}: {e}", path.display())))?;
        log!(LogLevel::Info, "acme: using {} with the account in {}", directory, path.display());

        return Account::builder()
            .map_err(|e| Error::Acme(format!("acme client: {e}")))?
            .from_credentials(credentials)
            .await
            .map_err(|e| Error::Acme(format!("loading account from {}: {e}", path.display())));
    }

    let contact = if config.acme.contact_email.is_empty() {
        Vec::new()
    } else {
        vec![format!("mailto:{}", config.acme.contact_email)]
    };

    log!(LogLevel::Info, "acme: creating a new account on {} at {}", directory, path.display());
    let (account, credentials) = Account::builder()
        .map_err(|e| Error::Acme(format!("acme client: {e}")))?
        .create(
            &NewAccount {
                contact: &contact.iter().map(String::as_str).collect::<Vec<_>>(),
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory,
            None,
        )
        .await
        .map_err(|e| Error::Acme(format!("creating account: {e}")))?;

    store(&path, &credentials)?;
    Ok(account)
}

fn credentials_path(config: &Config) -> PathBuf {
    let path = &config.acme.account_key_path;
    if config.acme.staging {
        let mut name = path.as_os_str().to_owned();
        name.push(".staging");
        PathBuf::from(name)
    } else {
        path.clone()
    }
}

fn store(path: &Path, credentials: &AccountCredentials) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::Acme(format!("creating {}: {e}", parent.display())))?;
    }

    let json = serde_json::to_string_pretty(credentials)
        .map_err(|e| Error::Acme(format!("serializing account credentials: {e}")))?;

    // Written through a temp file with the mode set before any content is in
    // it, so the key material is never briefly world-readable.
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, json)
        .map_err(|e| Error::Acme(format!("writing {}: {e}", tmp.display())))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::Acme(format!("chmod {}: {e}", tmp.display())))?;
    }

    std::fs::rename(&tmp, path)
        .map_err(|e| Error::Acme(format!("installing {}: {e}", path.display())))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_and_production_credentials_live_in_different_files() {
        let mut config = Config::default();
        config.acme.staging = true;
        let staging = credentials_path(&config);

        config.acme.staging = false;
        let production = credentials_path(&config);

        assert_ne!(staging, production);
        assert!(staging.to_string_lossy().ends_with(".staging"));
    }

    #[tokio::test]
    async fn a_staging_account_at_the_production_path_is_refused() {
        let dir = std::env::temp_dir().join(format!("ais_domains_acct_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = Config::default();
        config.acme.staging = false;
        config.acme.account_key_path = dir.join("acme.key");
        std::fs::write(
            &config.acme.account_key_path,
            r#"{"id":"x","key_pkcs8":"","directory":"https://acme-staging-v02.api.letsencrypt.org/directory"}"#,
        )
        .unwrap();

        let err = load_or_create(&config).await.err().expect("must refuse a staging account").to_string();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(err.contains("move that file aside"), "{err}");
    }
}
