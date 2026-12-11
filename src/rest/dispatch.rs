//! `POST /v1/<RpcName>`: one JSON request in, the RPC's response out.
//!
//! Every method here calls the very same `DomainService` implementation the
//! gRPC server serves. Only the methods in [`METHODS`] are reachable; the
//! rest are left out on purpose:
//!
//! * `WatchDomain` streams, which this channel does not do;
//! * `CreateOrder` spends money on a person's behalf;
//! * the Super-only operator RPCs (reserved names, inventory, parking the
//!   free zone, service hosts), which no org token could pass anyway.

use axum::http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tonic::{Code, Request, Status};

use crate::grpc::service::Domains;
use crate::proto::domains::domain_service_server::DomainService;
use crate::proto::domains::*;

/// What a method can do, which decides the scope it needs and whether the
/// call is written to `audit_log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Read,
    Write,
}

/// Every method this channel serves, with its class.
pub const METHODS: &[(&str, Class)] = &[
    ("SearchDomains", Class::Read),
    ("QuoteDomain", Class::Read),
    ("GetOrder", Class::Read),
    ("ListOrders", Class::Read),
    ("AddDomain", Class::Write),
    ("GetDomain", Class::Read),
    ("ListDomains", Class::Read),
    ("RemoveDomain", Class::Write),
    ("VerifyDomainNow", Class::Write),
    ("AttachDomain", Class::Write),
    ("DetachDomain", Class::Write),
    ("ValidateFreeformVhost", Class::Read),
    ("ApplyFreeformVhost", Class::Write),
    ("InviteDomainMember", Class::Write),
    ("ListDomainMembers", Class::Read),
    ("RemoveDomainMember", Class::Write),
    ("ListDnsRecords", Class::Read),
    ("CreateDnsRecord", Class::Write),
    ("UpdateDnsRecord", Class::Write),
    ("DeleteDnsRecord", Class::Write),
    ("AssignDomain", Class::Write),
    ("ListAdoptedVhosts", Class::Read),
    ("GetAdoptedVhostContent", Class::Read),
    ("ConvertVhost", Class::Write),
    ("ListCertificates", Class::Read),
    ("ForceRenew", Class::Write),
    ("PublishNow", Class::Write),
    ("ListReleases", Class::Read),
    ("CheckFreeName", Class::Read),
    ("ClaimFreeAddress", Class::Write),
];

pub fn class_of(method: &str) -> Option<Class> {
    METHODS.iter().find(|(name, _)| *name == method).map(|(_, class)| *class)
}

/// Whether a token's scopes cover a call, before the handler's own checks.
///
/// Publishing needs the `publish` scope and nothing else. Every other change
/// needs `write`; the handlers that also want a step-up (RemoveDomain,
/// ForceRenew, DeleteDnsRecord, ...) additionally check for `elevated`
/// themselves, through the synthesized claims.
pub fn permits(scopes: &crate::rest::principal::Scopes, method: &str, class: Class) -> bool {
    match (method, class) {
        ("PublishNow", _) => scopes.publish,
        ("ListReleases", _) => scopes.publish || scopes.read,
        (_, Class::Read) => scopes.read,
        (_, Class::Write) => scopes.write,
    }
}

/// A failed call, ready to become an HTTP response.
#[derive(Debug)]
pub struct CallError {
    pub http: StatusCode,
    pub code: String,
    pub message: String,
}

impl CallError {
    pub fn new(http: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self { http, code: code.to_owned(), message: message.into() }
    }
}

impl From<Status> for CallError {
    fn from(status: Status) -> Self {
        Self { http: http_status(status.code()), code: format!("{:?}", status.code()), message: status.message().to_owned() }
    }
}

/// gRPC status code to HTTP status.
pub fn http_status(code: Code) -> StatusCode {
    match code {
        Code::Ok => StatusCode::OK,
        Code::InvalidArgument | Code::OutOfRange => StatusCode::BAD_REQUEST,
        Code::Unauthenticated => StatusCode::UNAUTHORIZED,
        Code::PermissionDenied => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::AlreadyExists | Code::FailedPrecondition | Code::Aborted => StatusCode::CONFLICT,
        Code::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        Code::Unimplemented => StatusCode::NOT_IMPLEMENTED,
        Code::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        Code::DeadlineExceeded => StatusCode::GATEWAY_TIMEOUT,
        Code::Cancelled | Code::Unknown | Code::Internal | Code::DataLoss => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Removes the gRPC credential fields from a request body. The REST
/// principal is the credential; a token pasted into the body is neither
/// needed nor wanted anywhere near a log.
pub fn strip_tokens(body: &mut serde_json::Value) {
    if let Some(object) = body.as_object_mut() {
        object.remove("access_token");
        object.remove("elevated_token");
    }
}

/// The name a call is about, for `audit_log.target`.
pub fn target_of(body: &serde_json::Value) -> Option<String> {
    ["id_or_fqdn", "fqdn", "domain", "name"]
        .iter()
        .find_map(|key| body.get(*key))
        .and_then(|value| match value {
            serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
}

fn decode<T: DeserializeOwned>(body: serde_json::Value) -> Result<T, CallError> {
    serde_json::from_value(body)
        .map_err(|e| CallError::new(StatusCode::BAD_REQUEST, "InvalidArgument", format!("request body: {e}")))
}

fn encode<T: Serialize>(response: tonic::Response<T>) -> Result<serde_json::Value, CallError> {
    serde_json::to_value(response.into_inner())
        .map_err(|e| CallError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal", format!("response: {e}")))
}

/// Runs `method` with `body`. The caller has already authenticated, checked
/// the scope and entered `API_PRINCIPAL.scope(..)`.
pub async fn call(svc: &Domains, method: &str, body: serde_json::Value) -> Result<serde_json::Value, CallError> {
    macro_rules! rpc {
        ($req:ty, $method:ident) => {{
            let req: $req = decode(body)?;
            encode(svc.$method(Request::new(req)).await?)
        }};
    }

    match method {
        "SearchDomains" => rpc!(SearchRequest, search_domains),
        "QuoteDomain" => rpc!(QuoteRequest, quote_domain),
        "GetOrder" => rpc!(GetOrderRequest, get_order),
        "ListOrders" => rpc!(ListOrdersRequest, list_orders),
        "AddDomain" => rpc!(AddDomainRequest, add_domain),
        "GetDomain" => rpc!(GetDomainRequest, get_domain),
        "ListDomains" => rpc!(ListDomainsRequest, list_domains),
        "RemoveDomain" => rpc!(RemoveDomainRequest, remove_domain),
        "VerifyDomainNow" => rpc!(VerifyDomainRequest, verify_domain_now),
        "AttachDomain" => rpc!(AttachDomainRequest, attach_domain),
        "DetachDomain" => rpc!(DetachDomainRequest, detach_domain),
        "ValidateFreeformVhost" => rpc!(ValidateFreeformVhostRequest, validate_freeform_vhost),
        "ApplyFreeformVhost" => rpc!(ApplyFreeformVhostRequest, apply_freeform_vhost),
        "InviteDomainMember" => rpc!(InviteDomainMemberRequest, invite_domain_member),
        "ListDomainMembers" => rpc!(ListDomainMembersRequest, list_domain_members),
        "RemoveDomainMember" => rpc!(RemoveDomainMemberRequest, remove_domain_member),
        "ListDnsRecords" => rpc!(ListDnsRecordsRequest, list_dns_records),
        "CreateDnsRecord" => rpc!(CreateDnsRecordRequest, create_dns_record),
        "UpdateDnsRecord" => rpc!(UpdateDnsRecordRequest, update_dns_record),
        "DeleteDnsRecord" => rpc!(DeleteDnsRecordRequest, delete_dns_record),
        "AssignDomain" => rpc!(AssignDomainRequest, assign_domain),
        "ListAdoptedVhosts" => rpc!(ListAdoptedVhostsRequest, list_adopted_vhosts),
        "GetAdoptedVhostContent" => rpc!(GetAdoptedVhostContentRequest, get_adopted_vhost_content),
        "ConvertVhost" => rpc!(ConvertVhostRequest, convert_vhost),
        "ListCertificates" => rpc!(ListCertificatesRequest, list_certificates),
        "ForceRenew" => rpc!(ForceRenewRequest, force_renew),
        "PublishNow" => rpc!(PublishNowRequest, publish_now),
        "ListReleases" => rpc!(ListReleasesRequest, list_releases),
        "CheckFreeName" => rpc!(CheckFreeNameRequest, check_free_name),
        "ClaimFreeAddress" => rpc!(ClaimFreeAddressRequest, claim_free_address),
        _ => Err(CallError::new(StatusCode::NOT_FOUND, "NotFound", format!("no method {method:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_methods_are_not_served() {
        for method in ["WatchDomain", "CreateOrder", "ParkZone", "AddReservedName", "ProvisionServiceHost", "ListInventory"] {
            assert!(class_of(method).is_none(), "{method}");
        }
        assert_eq!(class_of("GetDomain"), Some(Class::Read));
        assert_eq!(class_of("RemoveDomain"), Some(Class::Write));
    }

    #[test]
    fn scopes_gate_by_class_and_publish_is_separate() {
        use crate::rest::principal::Scopes;
        let read = Scopes::parse("read").unwrap();
        let write = Scopes::parse("write").unwrap();
        let publish = Scopes::parse("publish").unwrap();
        assert!(permits(&read, "GetDomain", Class::Read));
        assert!(!permits(&read, "AddDomain", Class::Write));
        assert!(permits(&write, "AddDomain", Class::Write));
        assert!(!permits(&write, "PublishNow", Class::Write));
        assert!(permits(&publish, "PublishNow", Class::Write));
        assert!(!permits(&publish, "AttachDomain", Class::Write));
        assert!(!permits(&Scopes::parse("elevated").unwrap(), "RemoveDomain", Class::Write));
    }

    #[test]
    fn codes_map_to_http() {
        assert_eq!(http_status(Code::InvalidArgument), StatusCode::BAD_REQUEST);
        assert_eq!(http_status(Code::Unauthenticated), StatusCode::UNAUTHORIZED);
        assert_eq!(http_status(Code::PermissionDenied), StatusCode::FORBIDDEN);
        assert_eq!(http_status(Code::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(http_status(Code::FailedPrecondition), StatusCode::CONFLICT);
        assert_eq!(http_status(Code::ResourceExhausted), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(http_status(Code::Internal), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn tokens_are_stripped_and_targets_found() {
        let mut body = serde_json::json!({"access_token": "x", "elevated_token": "y", "id_or_fqdn": "a.example.com"});
        strip_tokens(&mut body);
        assert!(body.get("access_token").is_none() && body.get("elevated_token").is_none());
        assert_eq!(target_of(&body).as_deref(), Some("a.example.com"));
        assert_eq!(target_of(&serde_json::json!({"fqdn": "b.example.com"})).as_deref(), Some("b.example.com"));
        assert_eq!(target_of(&serde_json::json!({})), None);
    }

    #[test]
    fn proto_messages_round_trip_as_json_with_missing_fields_defaulted() {
        let req: AddDomainRequest = serde_json::from_value(serde_json::json!({"fqdn": "shop.example.com"})).unwrap();
        assert_eq!(req.fqdn, "shop.example.com");
        assert!(req.backends.is_empty());
        let back = serde_json::to_value(&req).unwrap();
        assert_eq!(back["fqdn"], "shop.example.com");
        assert!(serde_json::from_value::<GetDomainRequest>(serde_json::json!({"id_or_fqdn": 5})).is_err());
        let verify: VerifyDomainRequest =
            serde_json::from_value(serde_json::json!({"id_or_fqdn": "a.example.com", "skip_edge_check": true})).unwrap();
        assert!(verify.skip_edge_check);
        let verify: VerifyDomainRequest = serde_json::from_value(serde_json::json!({"id_or_fqdn": "a.example.com"})).unwrap();
        assert!(!verify.skip_edge_check, "off unless asked for");
    }
}
