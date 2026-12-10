//! Who is calling over the REST channel, and how that stands in for the
//! `ais_auth` answers the gRPC handlers would otherwise ask for.
//!
//! The REST layer never re-implements a handler: it calls the same
//! `DomainService` methods the gRPC server does, inside
//! [`API_PRINCIPAL`]`.scope(..)`. The few helpers in `grpc::service` that
//! talk to `ais_auth` check for a principal first and answer from the token's
//! own record instead. The gRPC server never sets the task-local, so a REST
//! token can never be used over gRPC.

use artisan_middleware::api::claims::{Claims, TokenType};
use artisan_middleware::api::roles::Role;
use artisan_middleware::identity::{Action, ResourceType};

/// What a token may do, set when it is minted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scopes {
    /// Get/List/Search/Check/Validate calls.
    pub read: bool,
    /// Ordinary changes: add, verify, attach, DNS records, ...
    pub write: bool,
    /// Stands in for the password re-check gRPC callers do through
    /// `ElevateSession`: RemoveDomain, ForceRenew, DeleteDnsRecord, ...
    pub elevated: bool,
    /// PublishNow and ListReleases, which are otherwise Super-only.
    pub publish: bool,
}

impl Scopes {
    pub const NAMES: [&'static str; 4] = ["read", "write", "elevated", "publish"];

    /// Parses the comma list stored in `api_tokens.scopes`. Unknown names are
    /// an error rather than ignored, so a typo at mint time is caught then.
    pub fn parse(list: &str) -> Result<Self, String> {
        let mut scopes = Scopes::default();
        for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match name {
                "read" => scopes.read = true,
                "write" => scopes.write = true,
                "elevated" => scopes.elevated = true,
                "publish" => scopes.publish = true,
                other => {
                    return Err(format!(
                        "unknown scope {other:?}; expected some of {}",
                        Scopes::NAMES.join(", ")
                    ));
                }
            }
        }
        Ok(scopes)
    }

    pub fn to_list(self) -> String {
        let mut names = Vec::new();
        if self.read {
            names.push("read");
        }
        if self.write {
            names.push("write");
        }
        if self.elevated {
            names.push("elevated");
        }
        if self.publish {
            names.push("publish");
        }
        names.join(",")
    }
}

/// An authenticated REST caller: one row of `api_tokens`.
#[derive(Debug, Clone)]
pub struct ApiPrincipal {
    pub token_id: u64,
    pub name: String,
    /// Every token is pinned to exactly one organization.
    pub organization_id: String,
    pub scopes: Scopes,
    /// Runners this token may point hostnames at. Empty means none.
    pub runner_ids: Vec<String>,
}

tokio::task_local! {
    pub static API_PRINCIPAL: ApiPrincipal;
}

/// The principal of the REST call running on this task, if any.
pub fn current() -> Option<ApiPrincipal> {
    API_PRINCIPAL.try_with(Clone::clone).ok()
}

impl ApiPrincipal {
    /// The actor recorded for this token in logs and `audit_log`.
    pub fn actor(&self) -> String {
        format!("api:{}", self.name)
    }

    /// The claims the gRPC handlers see: an org Admin of the token's org.
    /// `kind` is `Elevated` only for tokens with the `elevated` scope, which
    /// is what the handlers that inline-check `TokenType::Elevated` read.
    pub fn claims(&self) -> Claims {
        Claims {
            sub: self.actor(),
            role: Role::Admin,
            organization_id: self.organization_id.clone(),
            exp: u64::MAX,
            kind: if self.scopes.elevated { TokenType::Elevated } else { TokenType::Auth },
        }
    }

    /// The answer `ais_auth.EvaluateAccess` would otherwise give.
    ///
    /// Org ownership is not decided here: every handler runs
    /// `authz::may_write_domain`/`may_read_domain` against the token's org
    /// before or after this, exactly as for a gRPC Admin. What this replaces
    /// is the grant tier, which the token's scopes stand in for.
    pub fn evaluate_access(&self, resource_type: ResourceType, resource_id: &str, action: Action) -> bool {
        match resource_type {
            ResourceType::Project => self.runner_ids.iter().any(|runner| runner == resource_id),
            ResourceType::Domain => match action {
                Action::Read => self.scopes.read,
                Action::Write | Action::Grant => self.scopes.write,
                Action::Delete => self.scopes.elevated,
                // Ordering spends money on behalf of a person; never over REST.
                Action::Purchase => false,
                _ => false,
            },
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(scopes: &str) -> ApiPrincipal {
        ApiPrincipal {
            token_id: 1,
            name: "tool".into(),
            organization_id: "11111111-1111-1111-1111-111111111111".into(),
            scopes: Scopes::parse(scopes).unwrap(),
            runner_ids: vec!["runner-a".into()],
        }
    }

    #[test]
    fn scopes_round_trip_and_reject_unknown_names() {
        let scopes = Scopes::parse(" read, write ,publish").unwrap();
        assert_eq!(scopes, Scopes { read: true, write: true, elevated: false, publish: true });
        assert_eq!(scopes.to_list(), "read,write,publish");
        assert!(Scopes::parse("read,admin").is_err());
        assert_eq!(Scopes::parse("").unwrap(), Scopes::default());
    }

    #[test]
    fn claims_are_an_org_admin_and_elevated_only_with_the_scope() {
        let plain = principal("read,write").claims();
        assert_eq!(plain.role, Role::Admin);
        assert_eq!(plain.sub, "api:tool");
        assert_eq!(plain.organization_id, "11111111-1111-1111-1111-111111111111");
        assert!(plain.kind != TokenType::Elevated);
        assert!(principal("read,elevated").claims().kind == TokenType::Elevated);
    }

    #[test]
    fn access_follows_scopes_and_runner_list() {
        let p = principal("read,write");
        assert!(p.evaluate_access(ResourceType::Domain, "", Action::Write));
        assert!(!p.evaluate_access(ResourceType::Domain, "7", Action::Delete));
        assert!(!p.evaluate_access(ResourceType::Domain, "", Action::Purchase));
        assert!(p.evaluate_access(ResourceType::Project, "runner-a", Action::Write));
        assert!(!p.evaluate_access(ResourceType::Project, "runner-b", Action::Write));
        assert!(principal("elevated").evaluate_access(ResourceType::Domain, "7", Action::Delete));
    }

    #[test]
    fn there_is_no_principal_outside_a_scope() {
        assert!(current().is_none());
    }
}
