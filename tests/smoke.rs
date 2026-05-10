use alani_identity::{
    component_info, identity_catalog, CredentialId, CredentialKind, CredentialRecord,
    CredentialSecret, CredentialState, DataClass, IdentityError, IdentityRights, PrincipalId,
    PrincipalKind, PrincipalRecord, PrincipalSet, PrincipalState, RedactionState, SessionFlags,
    SessionId, SessionRecord, SessionScope, SessionState, StoreAccess, StoreDecision,
    StoreOperation, TraceContext, TrustDomain, IDENTITY_CATALOG,
};

fn principal_id(raw: u64) -> PrincipalId {
    PrincipalId::new(raw).expect("valid principal id")
}

fn credential_id(raw: u64) -> CredentialId {
    CredentialId::new(raw).expect("valid credential id")
}

fn session_id(raw: u64) -> SessionId {
    SessionId::new(raw).expect("valid session id")
}

fn admin_access() -> StoreAccess {
    StoreAccess::new(principal_id(1), IdentityRights::ADMINISTRATOR)
        .with_trace(TraceContext::new(10, 20))
}

#[test]
fn repository_identity_is_stable() {
    assert_eq!(alani_identity::repository_name(), "alani-identity");
    assert_eq!(
        alani_identity::module_names(),
        &["principal", "credential", "session", "store"]
    );
    assert_eq!(
        component_info().status,
        alani_identity::ComponentStatus::Experimental
    );
    assert_eq!(identity_catalog(), IDENTITY_CATALOG);
    assert!(IDENTITY_CATALOG.validate().is_ok());
}

#[test]
fn principal_records_validate_security_metadata() {
    let operator = PrincipalRecord::new(
        principal_id(7),
        "operator:root",
        PrincipalKind::Operator,
        TrustDomain::External,
    )
    .with_auth_epoch(3);
    assert!(operator.validate().is_ok());
    assert!(operator.requires_audit());
    assert!(operator.require_active().is_ok());

    let disabled = operator.with_state(PrincipalState::Disabled);
    assert_eq!(disabled.require_active(), Err(IdentityError::AccessDenied));

    let bad_label = PrincipalRecord::new(
        principal_id(8),
        "bad label",
        PrincipalKind::Agent,
        TrustDomain::Agent,
    );
    assert_eq!(bad_label.validate(), Err(IdentityError::InvalidLabel));

    let bad_redaction =
        operator.with_redaction(DataClass::Secret, RedactionState::SensitiveRedacted);
    assert_eq!(
        bad_redaction.validate(),
        Err(IdentityError::InvalidRedaction)
    );
}

#[test]
fn principal_set_rejects_duplicates_and_capacity_overflow() {
    let mut set: PrincipalSet<'_, 1> = PrincipalSet::new();
    let first = PrincipalRecord::new(
        principal_id(1),
        "svc:init",
        PrincipalKind::Service,
        TrustDomain::Runtime,
    );
    assert!(set.insert(first).is_ok());
    assert_eq!(set.len(), 1);
    assert_eq!(set.get_by_label("svc:init"), Some(first));

    let duplicate_label = PrincipalRecord::new(
        principal_id(2),
        "svc:init",
        PrincipalKind::Service,
        TrustDomain::Runtime,
    );
    assert_eq!(
        set.insert(duplicate_label),
        Err(IdentityError::DuplicatePrincipal)
    );

    let overflow = PrincipalRecord::new(
        principal_id(3),
        "svc:other",
        PrincipalKind::Service,
        TrustDomain::Runtime,
    );
    assert_eq!(set.insert(overflow), Err(IdentityError::CapacityExceeded));
}

#[test]
fn credential_records_fail_closed() {
    let credential = CredentialRecord::new(
        credential_id(11),
        principal_id(7),
        CredentialKind::PublicKey,
        "key:root",
        "kernel",
        "sha256:abcdef",
    )
    .with_times(100, 200);

    assert!(credential.validate().is_ok());
    assert!(credential.requires_audit());
    assert!(credential
        .require_usable(IdentityRights::AUTHENTICATE)
        .is_ok());

    let missing_right = credential.require_usable(IdentityRights::IDENTIFY);
    assert_eq!(missing_right, Err(IdentityError::AccessDenied));

    let revoked = credential.with_state(CredentialState::Revoked);
    assert_eq!(
        revoked.require_usable(IdentityRights::AUTHENTICATE),
        Err(IdentityError::Revoked)
    );

    let expired_window = credential.with_times(200, 100);
    assert_eq!(expired_window.validate(), Err(IdentityError::Expired));
}

#[test]
fn credential_secret_can_be_cleared_without_debug_surface() {
    let mut bytes = [1_u8, 2, 3, 4];
    {
        let mut secret =
            CredentialSecret::new(CredentialKind::PasswordVerifier, &mut bytes).unwrap();
        assert_eq!(secret.kind(), CredentialKind::PasswordVerifier);
        assert_eq!(secret.len(), 4);
        secret.clear();
    }
    assert_eq!(bytes, [0, 0, 0, 0]);

    let mut empty = [];
    assert!(matches!(
        CredentialSecret::new(CredentialKind::Token, &mut empty),
        Err(IdentityError::InvalidSecret)
    ));
}

#[test]
fn sessions_validate_flags_trace_and_authority() {
    let session = SessionRecord::new(
        session_id(21),
        principal_id(7),
        SessionScope::Operator,
        IdentityRights::OPERATOR,
    )
    .with_credential(credential_id(11))
    .with_auth_epoch(3)
    .with_times(100, 120, 200)
    .with_trace(TraceContext::new(30, 40));

    assert!(session.validate().is_ok());
    assert!(session.requires_audit());
    assert!(session.authorize(IdentityRights::IDENTIFY).is_ok());
    assert_eq!(
        session.authorize(IdentityRights::ADMIN),
        Err(IdentityError::AccessDenied)
    );

    let revoked = session.with_state(SessionState::Revoked);
    assert_eq!(
        revoked.authorize(IdentityRights::IDENTIFY),
        Err(IdentityError::Revoked)
    );

    let bad_flags = session.with_flags(SessionFlags(1 << 30));
    assert_eq!(bad_flags.validate(), Err(IdentityError::ReservedBits));

    let bad_trace = session.with_trace(TraceContext::new(1, 0));
    assert_eq!(bad_trace.validate(), Err(IdentityError::InvalidTrace));
}

#[test]
fn local_store_authorizes_and_audits_identity_mutations() {
    let mut store: alani_identity::IdentityStore<'_, 4, 4, 4> =
        alani_identity::IdentityStore::new();
    let admin = admin_access();
    let denied = StoreAccess::new(principal_id(99), IdentityRights::NONE);

    let root = PrincipalRecord::new(
        principal_id(1),
        "operator:root",
        PrincipalKind::Operator,
        TrustDomain::External,
    );
    assert_eq!(
        store.add_principal(denied, root),
        Err(IdentityError::AccessDenied)
    );

    let audit = store.add_principal(admin, root).unwrap();
    assert_eq!(audit.operation, StoreOperation::AddPrincipal);
    assert_eq!(audit.decision, StoreDecision::Allow);
    assert!(audit.validate().is_ok());
    assert_eq!(store.principal_len(), 1);

    let resolved = store.principal(admin, principal_id(1)).unwrap();
    assert_eq!(resolved.label, "operator:root");

    let credential = CredentialRecord::new(
        credential_id(2),
        principal_id(1),
        CredentialKind::PublicKey,
        "cred:root",
        "kernel",
        "sha256:root",
    );
    let credential_audit = store.issue_credential(admin, credential).unwrap();
    assert_eq!(credential_audit.operation, StoreOperation::IssueCredential);
    assert_eq!(store.credential_len(), 1);

    let session = SessionRecord::new(
        session_id(3),
        principal_id(1),
        SessionScope::Operator,
        IdentityRights::OPERATOR,
    )
    .with_credential(credential_id(2));
    let session_audit = store.open_session(admin, session).unwrap();
    assert_eq!(session_audit.operation, StoreOperation::OpenSession);
    assert_eq!(store.session_len(), 1);

    let close_audit = store.close_session(admin, session_id(3)).unwrap();
    assert_eq!(close_audit.operation, StoreOperation::CloseSession);
    assert_eq!(
        store.session(session_id(3)).unwrap().state,
        SessionState::Closed
    );

    let revoke_audit = store.revoke_credential(admin, credential_id(2)).unwrap();
    assert_eq!(revoke_audit.operation, StoreOperation::RevokeCredential);
    assert_eq!(
        store.credential(credential_id(2)).unwrap().state,
        CredentialState::Revoked
    );
}
