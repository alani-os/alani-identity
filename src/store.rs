//! Fixed-capacity local identity store.
//!
//! The store is a host-mode and early-integration skeleton. It validates
//! principal, credential, and session records; rejects duplicate identities;
//! and provides explicit authorization checks for operations that change
//! authority or persistent state.

use crate::credential::{
    CredentialId, CredentialRecord, CredentialState, ISSUE_RIGHTS, REVOKE_RIGHTS,
};
use crate::principal::{PrincipalId, PrincipalRecord, PrincipalSet, PrincipalState};
use crate::session::{
    SessionId, SessionRecord, SessionState, CLOSE_SESSION_RIGHTS, OPEN_SESSION_RIGHTS,
};
use crate::{
    DataClass, IdentityError, IdentityResult, IdentityRights, RedactionState, TraceContext,
    IDENTITY_RIGHT_AUDIT, IDENTITY_RIGHT_IDENTIFY, IDENTITY_RIGHT_STORE_READ,
    IDENTITY_RIGHT_STORE_WRITE,
};

/// Store lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreState {
    /// Store accepts reads and writes.
    Open = 1,
    /// Store accepts reads but rejects mutations.
    ReadOnly = 2,
    /// Store is sealed and rejects further operations.
    Sealed = 3,
    /// Store is closed.
    Closed = 4,
}

impl StoreState {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ReadOnly => "read_only",
            Self::Sealed => "sealed",
            Self::Closed => "closed",
        }
    }

    /// Returns `true` when reads are allowed.
    pub const fn allows_read(self) -> bool {
        matches!(self, Self::Open | Self::ReadOnly)
    }

    /// Returns `true` when writes are allowed.
    pub const fn allows_write(self) -> bool {
        matches!(self, Self::Open)
    }
}

/// Identity store operation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreOperation {
    /// Resolve a principal by identifier or label.
    ResolvePrincipal = 1,
    /// Add a principal record.
    AddPrincipal = 2,
    /// Change principal lifecycle state.
    UpdatePrincipal = 3,
    /// Add a credential record.
    IssueCredential = 4,
    /// Change credential lifecycle state to revoked.
    RevokeCredential = 5,
    /// Open a session.
    OpenSession = 6,
    /// Close a session.
    CloseSession = 7,
    /// Seal the store.
    SealStore = 8,
}

impl StoreOperation {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ResolvePrincipal => "resolve_principal",
            Self::AddPrincipal => "add_principal",
            Self::UpdatePrincipal => "update_principal",
            Self::IssueCredential => "issue_credential",
            Self::RevokeCredential => "revoke_credential",
            Self::OpenSession => "open_session",
            Self::CloseSession => "close_session",
            Self::SealStore => "seal_store",
        }
    }

    /// Rights required to perform this operation.
    pub const fn required_rights(self) -> IdentityRights {
        match self {
            Self::ResolvePrincipal => {
                IdentityRights(IDENTITY_RIGHT_IDENTIFY | IDENTITY_RIGHT_STORE_READ)
            }
            Self::AddPrincipal | Self::UpdatePrincipal => {
                IdentityRights(IDENTITY_RIGHT_STORE_WRITE | IDENTITY_RIGHT_AUDIT)
            }
            Self::IssueCredential => {
                IdentityRights(IDENTITY_RIGHT_STORE_WRITE | IDENTITY_RIGHT_AUDIT)
                    .union(ISSUE_RIGHTS)
            }
            Self::RevokeCredential => {
                IdentityRights(IDENTITY_RIGHT_STORE_WRITE | IDENTITY_RIGHT_AUDIT)
                    .union(REVOKE_RIGHTS)
            }
            Self::OpenSession => OPEN_SESSION_RIGHTS.union(IdentityRights(IDENTITY_RIGHT_AUDIT)),
            Self::CloseSession => CLOSE_SESSION_RIGHTS.union(IdentityRights(IDENTITY_RIGHT_AUDIT)),
            Self::SealStore => IdentityRights(IDENTITY_RIGHT_STORE_WRITE | IDENTITY_RIGHT_AUDIT)
                .union(IdentityRights::ADMIN),
        }
    }

    /// Returns `true` when this operation mutates authority or persistent state.
    pub const fn is_audit_critical(self) -> bool {
        !matches!(self, Self::ResolvePrincipal)
    }
}

/// Store authorization decision.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreDecision {
    /// Operation is allowed.
    Allow = 1,
    /// Operation is denied and should be audited.
    Deny = 2,
}

impl StoreDecision {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Caller access view for identity-store operations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StoreAccess {
    /// Caller principal.
    pub principal: PrincipalId,
    /// Rights presented by the caller.
    pub rights: IdentityRights,
    /// Trace context for the operation.
    pub trace: TraceContext,
}

impl StoreAccess {
    /// Creates a store access descriptor.
    pub const fn new(principal: PrincipalId, rights: IdentityRights) -> Self {
        Self {
            principal,
            rights,
            trace: TraceContext::EMPTY,
        }
    }

    /// Adds trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Validates principal, rights, and trace context.
    pub fn validate(self) -> IdentityResult<()> {
        self.principal.validate()?;
        IdentityRights::from_bits(self.rights.bits())?;
        self.trace.validate()
    }

    /// Evaluates operation authorization without touching store state.
    pub const fn evaluate(self, operation: StoreOperation) -> StoreDecision {
        if self.rights.contains(operation.required_rights()) {
            StoreDecision::Allow
        } else {
            StoreDecision::Deny
        }
    }
}

/// Structured audit record emitted by identity-store operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityAuditRecord<'a> {
    /// Monotonic sequence supplied by the caller or future audit sink.
    pub sequence: u64,
    /// Principal requesting the operation.
    pub principal: PrincipalId,
    /// Operation being attempted.
    pub operation: StoreOperation,
    /// Resource label or identifier.
    pub resource: &'a str,
    /// Authorization decision.
    pub decision: StoreDecision,
    /// Whether the operation completed successfully.
    pub success: bool,
    /// Sensitivity classification.
    pub data_class: DataClass,
    /// Redaction state.
    pub redaction: RedactionState,
    /// Trace context propagated from the operation.
    pub trace: TraceContext,
}

impl<'a> IdentityAuditRecord<'a> {
    /// Creates an audit record for an identity-store operation.
    pub const fn new(
        sequence: u64,
        principal: PrincipalId,
        operation: StoreOperation,
        resource: &'a str,
        decision: StoreDecision,
        success: bool,
    ) -> Self {
        Self {
            sequence,
            principal,
            operation,
            resource,
            decision,
            success,
            data_class: DataClass::Sensitive,
            redaction: RedactionState::SensitiveRedacted,
            trace: TraceContext::EMPTY,
        }
    }

    /// Adds trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Returns `true` when this record represents a security denial.
    pub const fn is_denial(self) -> bool {
        matches!(self.decision, StoreDecision::Deny)
    }

    /// Validates required audit metadata.
    pub fn validate(self) -> IdentityResult<()> {
        if self.sequence == 0 || self.resource.is_empty() {
            return Err(IdentityError::MissingField);
        }
        self.principal.validate()?;
        crate::validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }
}

/// Fixed-capacity identity store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityStore<'a, const P: usize, const C: usize, const S: usize> {
    state: StoreState,
    principals: PrincipalSet<'a, P>,
    credentials: [Option<CredentialRecord<'a>>; C],
    sessions: [Option<SessionRecord>; S],
    credential_len: usize,
    session_len: usize,
    audit_sequence: u64,
}

impl<'a, const P: usize, const C: usize, const S: usize> IdentityStore<'a, P, C, S> {
    /// Creates an empty open identity store.
    pub const fn new() -> Self {
        Self {
            state: StoreState::Open,
            principals: PrincipalSet::new(),
            credentials: [None; C],
            sessions: [None; S],
            credential_len: 0,
            session_len: 0,
            audit_sequence: 0,
        }
    }

    /// Returns store lifecycle state.
    pub const fn state(&self) -> StoreState {
        self.state
    }

    /// Returns principal count.
    pub const fn principal_len(&self) -> usize {
        self.principals.len()
    }

    /// Returns credential count.
    pub const fn credential_len(&self) -> usize {
        self.credential_len
    }

    /// Returns session count.
    pub const fn session_len(&self) -> usize {
        self.session_len
    }

    /// Returns the next audit sequence that will be assigned.
    pub const fn next_audit_sequence(&self) -> u64 {
        self.audit_sequence + 1
    }

    /// Returns the principal table.
    pub const fn principals(&self) -> &PrincipalSet<'a, P> {
        &self.principals
    }

    /// Evaluates store state and caller authority.
    pub fn authorize(&self, access: StoreAccess, operation: StoreOperation) -> IdentityResult<()> {
        access.validate()?;
        if matches!(self.state, StoreState::Closed | StoreState::Sealed) {
            return Err(IdentityError::Closed);
        }
        if !self.state.allows_write() && operation.is_audit_critical() {
            return Err(IdentityError::AccessDenied);
        }
        if !self.state.allows_read() && matches!(operation, StoreOperation::ResolvePrincipal) {
            return Err(IdentityError::Closed);
        }
        if matches!(access.evaluate(operation), StoreDecision::Deny) {
            return Err(IdentityError::AccessDenied);
        }
        Ok(())
    }

    /// Builds an audit record for an attempted operation.
    pub fn audit_record(
        &mut self,
        access: StoreAccess,
        operation: StoreOperation,
        resource: &'a str,
        success: bool,
    ) -> IdentityAuditRecord<'a> {
        self.audit_sequence = self.audit_sequence.saturating_add(1);
        IdentityAuditRecord::new(
            self.audit_sequence,
            access.principal,
            operation,
            resource,
            access.evaluate(operation),
            success,
        )
        .with_trace(access.trace)
    }

    /// Adds a principal after authorization and validation.
    pub fn add_principal(
        &mut self,
        access: StoreAccess,
        principal: PrincipalRecord<'a>,
    ) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::AddPrincipal)?;
        self.principals.insert(principal)?;
        Ok(self.audit_record(access, StoreOperation::AddPrincipal, principal.label, true))
    }

    /// Returns a principal by identifier.
    pub fn principal(
        &self,
        access: StoreAccess,
        id: PrincipalId,
    ) -> IdentityResult<PrincipalRecord<'a>> {
        self.authorize(access, StoreOperation::ResolvePrincipal)?;
        self.principals
            .get(id)
            .ok_or(IdentityError::PrincipalNotFound)
    }

    /// Returns a principal by label.
    pub fn principal_by_label(
        &self,
        access: StoreAccess,
        label: &str,
    ) -> IdentityResult<PrincipalRecord<'a>> {
        self.authorize(access, StoreOperation::ResolvePrincipal)?;
        self.principals
            .get_by_label(label)
            .ok_or(IdentityError::PrincipalNotFound)
    }

    /// Updates principal state after authorization.
    pub fn set_principal_state(
        &mut self,
        access: StoreAccess,
        id: PrincipalId,
        state: PrincipalState,
    ) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::UpdatePrincipal)?;
        self.principals.set_state(id, state)?;
        Ok(self.audit_record(access, StoreOperation::UpdatePrincipal, "principal", true))
    }

    /// Adds a credential after authorization, principal lookup, and validation.
    pub fn issue_credential(
        &mut self,
        access: StoreAccess,
        credential: CredentialRecord<'a>,
    ) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::IssueCredential)?;
        credential.validate()?;
        self.principals
            .get(credential.principal)
            .ok_or(IdentityError::PrincipalNotFound)?
            .require_active()?;
        if self.credential(credential.id).is_some()
            || self
                .credentials
                .iter()
                .flatten()
                .any(|existing| existing.fingerprint == credential.fingerprint)
        {
            return Err(IdentityError::DuplicateCredential);
        }
        let slot = self
            .credentials
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(IdentityError::CapacityExceeded)?;
        *slot = Some(credential);
        self.credential_len += 1;
        Ok(self.audit_record(
            access,
            StoreOperation::IssueCredential,
            credential.label,
            true,
        ))
    }

    /// Returns a credential by identifier without authorization side effects.
    pub fn credential(&self, id: CredentialId) -> Option<CredentialRecord<'a>> {
        self.credentials
            .iter()
            .flatten()
            .copied()
            .find(|record| record.id == id)
    }

    /// Revokes a credential after authorization.
    pub fn revoke_credential(
        &mut self,
        access: StoreAccess,
        id: CredentialId,
    ) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::RevokeCredential)?;
        let credential = self
            .credentials
            .iter_mut()
            .flatten()
            .find(|credential| credential.id == id)
            .ok_or(IdentityError::CredentialNotFound)?;
        credential.state = CredentialState::Revoked;
        Ok(self.audit_record(access, StoreOperation::RevokeCredential, "credential", true))
    }

    /// Opens a session after authorization and principal validation.
    pub fn open_session(
        &mut self,
        access: StoreAccess,
        session: SessionRecord,
    ) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::OpenSession)?;
        session.validate()?;
        let principal = self
            .principals
            .get(session.principal)
            .ok_or(IdentityError::PrincipalNotFound)?;
        principal.require_active()?;
        if principal.auth_epoch != session.auth_epoch {
            return Err(IdentityError::AccessDenied);
        }
        if let Some(credential_id) = session.credential {
            let credential = self
                .credential(credential_id)
                .ok_or(IdentityError::CredentialNotFound)?;
            if credential.principal != session.principal {
                return Err(IdentityError::AccessDenied);
            }
            credential.require_usable(session.rights)?;
        }
        if self.session(session.id).is_some() {
            return Err(IdentityError::DuplicateSession);
        }
        let slot = self
            .sessions
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(IdentityError::CapacityExceeded)?;
        *slot = Some(session);
        self.session_len += 1;
        Ok(self.audit_record(access, StoreOperation::OpenSession, "session", true))
    }

    /// Returns a session by identifier without authorization side effects.
    pub fn session(&self, id: SessionId) -> Option<SessionRecord> {
        self.sessions
            .iter()
            .flatten()
            .copied()
            .find(|record| record.id == id)
    }

    /// Closes a session after authorization.
    pub fn close_session(
        &mut self,
        access: StoreAccess,
        id: SessionId,
    ) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::CloseSession)?;
        let session = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|session| session.id == id)
            .ok_or(IdentityError::SessionNotFound)?;
        session.state = SessionState::Closed;
        Ok(self.audit_record(access, StoreOperation::CloseSession, "session", true))
    }

    /// Seals the store against further reads and writes.
    pub fn seal(&mut self, access: StoreAccess) -> IdentityResult<IdentityAuditRecord<'a>> {
        self.authorize(access, StoreOperation::SealStore)?;
        self.state = StoreState::Sealed;
        Ok(self.audit_record(access, StoreOperation::SealStore, "identity_store", true))
    }
}

impl<const P: usize, const C: usize, const S: usize> Default for IdentityStore<'_, P, C, S> {
    fn default() -> Self {
        Self::new()
    }
}

/// Store module descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> StoreDescriptor<'a> {
    /// Creates a store component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}
