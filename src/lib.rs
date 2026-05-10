#![cfg_attr(not(feature = "std"), no_std)]

//! Principal, credential, session, and local identity-store contracts for Alani.
//!
//! `alani-identity` owns identity metadata while sibling repositories stabilize
//! their ABI, protocol, security, and audit crates. The public surface is kept
//! dependency-free, `no_std` compatible, and explicit about validation,
//! redaction, trace context, and fail-closed authority checks.

pub mod credential;
pub mod principal;
pub mod session;
pub mod store;

pub use credential::{
    CredentialDescriptor, CredentialId, CredentialKind, CredentialRecord, CredentialSecret,
    CredentialState, MAX_CREDENTIAL_FINGERPRINT_LEN, MAX_CREDENTIAL_LABEL_LEN,
};
pub use principal::{
    PrincipalDescriptor, PrincipalId, PrincipalKind, PrincipalRecord, PrincipalSet, PrincipalState,
    TrustDomain, MAX_PRINCIPAL_LABEL_LEN,
};
pub use session::{
    SessionDescriptor, SessionFlags, SessionId, SessionRecord, SessionScope, SessionState,
};
pub use store::{
    IdentityAuditRecord, IdentityStore, StoreAccess, StoreDecision, StoreDescriptor,
    StoreOperation, StoreState,
};

/// Repository name.
pub const REPOSITORY: &str = "alani-identity";

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Public module names exposed by this crate.
pub const MODULES: &[&str] = &["principal", "credential", "session", "store"];

/// Feature bit for principal metadata and validation.
pub const IDENTITY_FEATURE_PRINCIPALS: u64 = 1 << 0;
/// Feature bit for credential metadata and secret-material wrappers.
pub const IDENTITY_FEATURE_CREDENTIALS: u64 = 1 << 1;
/// Feature bit for session descriptors and lifecycle transitions.
pub const IDENTITY_FEATURE_SESSIONS: u64 = 1 << 2;
/// Feature bit for fixed-capacity local identity stores.
pub const IDENTITY_FEATURE_LOCAL_STORE: u64 = 1 << 3;
/// Feature bit for audit-record skeletons on identity mutations.
pub const IDENTITY_FEATURE_AUDIT_RECORDS: u64 = 1 << 4;
/// Feature bit for trace-context propagation.
pub const IDENTITY_FEATURE_TRACE_CONTEXT: u64 = 1 << 5;
/// Feature bit for attestation subject metadata.
pub const IDENTITY_FEATURE_ATTESTATION_SUBJECTS: u64 = 1 << 6;

/// All identity feature bits known by this crate version.
pub const IDENTITY_KNOWN_FEATURES: u64 = IDENTITY_FEATURE_PRINCIPALS
    | IDENTITY_FEATURE_CREDENTIALS
    | IDENTITY_FEATURE_SESSIONS
    | IDENTITY_FEATURE_LOCAL_STORE
    | IDENTITY_FEATURE_AUDIT_RECORDS
    | IDENTITY_FEATURE_TRACE_CONTEXT
    | IDENTITY_FEATURE_ATTESTATION_SUBJECTS;

/// Caller may resolve principal metadata.
pub const IDENTITY_RIGHT_IDENTIFY: u64 = 1 << 0;
/// Caller may verify credentials.
pub const IDENTITY_RIGHT_AUTHENTICATE: u64 = 1 << 1;
/// Caller may issue credentials.
pub const IDENTITY_RIGHT_ISSUE_CREDENTIAL: u64 = 1 << 2;
/// Caller may revoke credentials.
pub const IDENTITY_RIGHT_REVOKE_CREDENTIAL: u64 = 1 << 3;
/// Caller may open sessions.
pub const IDENTITY_RIGHT_OPEN_SESSION: u64 = 1 << 4;
/// Caller may close sessions.
pub const IDENTITY_RIGHT_CLOSE_SESSION: u64 = 1 << 5;
/// Caller may process attestation subjects.
pub const IDENTITY_RIGHT_ATTEST: u64 = 1 << 6;
/// Caller may read identity-store records.
pub const IDENTITY_RIGHT_STORE_READ: u64 = 1 << 7;
/// Caller may mutate identity-store records.
pub const IDENTITY_RIGHT_STORE_WRITE: u64 = 1 << 8;
/// Caller may emit durable audit evidence.
pub const IDENTITY_RIGHT_AUDIT: u64 = 1 << 9;
/// Caller has administrative identity authority.
pub const IDENTITY_RIGHT_ADMIN: u64 = 1 << 10;

/// All identity rights known by this crate version.
pub const IDENTITY_KNOWN_RIGHTS: u64 = IDENTITY_RIGHT_IDENTIFY
    | IDENTITY_RIGHT_AUTHENTICATE
    | IDENTITY_RIGHT_ISSUE_CREDENTIAL
    | IDENTITY_RIGHT_REVOKE_CREDENTIAL
    | IDENTITY_RIGHT_OPEN_SESSION
    | IDENTITY_RIGHT_CLOSE_SESSION
    | IDENTITY_RIGHT_ATTEST
    | IDENTITY_RIGHT_STORE_READ
    | IDENTITY_RIGHT_STORE_WRITE
    | IDENTITY_RIGHT_AUDIT
    | IDENTITY_RIGHT_ADMIN;

/// Result alias for identity validation and store operations.
pub type IdentityResult<T> = Result<T, IdentityError>;

/// Error taxonomy for identity validation, authority checks, and store actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    /// A required field was empty or omitted.
    MissingField,
    /// A bounded field exceeded its documented maximum length.
    FieldTooLong,
    /// A label contained a disallowed character.
    InvalidLabel,
    /// Unknown rights or flag bits were supplied.
    ReservedBits,
    /// Principal identifier or record was invalid.
    InvalidPrincipal,
    /// Principal identifier was not found.
    PrincipalNotFound,
    /// Principal identifier or label already exists.
    DuplicatePrincipal,
    /// Credential identifier or record was invalid.
    InvalidCredential,
    /// Credential identifier was not found.
    CredentialNotFound,
    /// Credential identifier or fingerprint already exists.
    DuplicateCredential,
    /// Secret credential material failed validation.
    InvalidSecret,
    /// Session identifier or record was invalid.
    InvalidSession,
    /// Session identifier was not found.
    SessionNotFound,
    /// Session identifier already exists.
    DuplicateSession,
    /// A session or credential is revoked.
    Revoked,
    /// A session or credential is expired.
    Expired,
    /// A closed store or session was used.
    Closed,
    /// Access was denied by a fail-closed authority check.
    AccessDenied,
    /// The operation requires audit authority or audit evidence.
    AuditRequired,
    /// Trace context had only one identifier populated.
    InvalidTrace,
    /// Redaction state is incompatible with the data class.
    InvalidRedaction,
    /// A fixed-capacity table is full.
    CapacityExceeded,
    /// Internal invariant failed.
    Internal,
}

impl IdentityError {
    /// Stable reason label for diagnostics and tests.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MissingField => "missing_field",
            Self::FieldTooLong => "field_too_long",
            Self::InvalidLabel => "invalid_label",
            Self::ReservedBits => "reserved_bits",
            Self::InvalidPrincipal => "invalid_principal",
            Self::PrincipalNotFound => "principal_not_found",
            Self::DuplicatePrincipal => "duplicate_principal",
            Self::InvalidCredential => "invalid_credential",
            Self::CredentialNotFound => "credential_not_found",
            Self::DuplicateCredential => "duplicate_credential",
            Self::InvalidSecret => "invalid_secret",
            Self::InvalidSession => "invalid_session",
            Self::SessionNotFound => "session_not_found",
            Self::DuplicateSession => "duplicate_session",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Closed => "closed",
            Self::AccessDenied => "access_denied",
            Self::AuditRequired => "audit_required",
            Self::InvalidTrace => "invalid_trace",
            Self::InvalidRedaction => "invalid_redaction",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::Internal => "internal",
        }
    }

    /// Returns `true` when the error represents a fail-closed security path.
    pub const fn is_security_relevant(self) -> bool {
        matches!(
            self,
            Self::ReservedBits
                | Self::Revoked
                | Self::Expired
                | Self::AccessDenied
                | Self::AuditRequired
                | Self::InvalidRedaction
                | Self::InvalidSecret
        )
    }
}

/// Data sensitivity classification for identity metadata.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataClass {
    /// Public metadata.
    Public = 0,
    /// Operational metadata suitable for trusted operators.
    Operational = 1,
    /// Sensitive metadata requiring redaction before broad export.
    Sensitive = 2,
    /// Secret metadata that must never be exported in raw form.
    Secret = 3,
}

impl DataClass {
    /// Returns `true` when data with this class must be redacted before export.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::Sensitive | Self::Secret)
    }

    /// Stable data class label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::Sensitive => "sensitive",
            Self::Secret => "secret",
        }
    }
}

/// Redaction state applied to identity metadata.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedactionState {
    /// Public fields only.
    Public = 0,
    /// Operational metadata only.
    Operational = 1,
    /// Sensitive fields were redacted.
    SensitiveRedacted = 2,
    /// Secret fields were redacted.
    SecretRedacted = 3,
    /// Sensitive fields are present and must not be exported broadly.
    UnredactedSensitive = 4,
}

impl RedactionState {
    /// Stable redaction label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::SensitiveRedacted => "sensitive_redacted",
            Self::SecretRedacted => "secret_redacted",
            Self::UnredactedSensitive => "unredacted_sensitive",
        }
    }
}

/// Stable trace context copied from observability/syscall layers when present.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TraceContext {
    /// Trace identifier shared across component boundaries.
    pub trace_id: u64,
    /// Current span identifier.
    pub span_id: u64,
}

impl TraceContext {
    /// Empty trace context used when no trace is available.
    pub const EMPTY: Self = Self {
        trace_id: 0,
        span_id: 0,
    };

    /// Creates a trace context from stable identifiers.
    pub const fn new(trace_id: u64, span_id: u64) -> Self {
        Self { trace_id, span_id }
    }

    /// Returns `true` when both trace and span identifiers are present.
    pub const fn is_present(self) -> bool {
        self.trace_id != 0 && self.span_id != 0
    }

    /// Validates that trace identifiers are either both present or both absent.
    pub const fn validate(self) -> IdentityResult<()> {
        if (self.trace_id == 0) != (self.span_id == 0) {
            Err(IdentityError::InvalidTrace)
        } else {
            Ok(())
        }
    }
}

/// Identity authority bitmap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IdentityRights(pub u64);

impl IdentityRights {
    /// No authority.
    pub const NONE: Self = Self(0);
    /// Identify principals.
    pub const IDENTIFY: Self = Self(IDENTITY_RIGHT_IDENTIFY);
    /// Authenticate credentials.
    pub const AUTHENTICATE: Self = Self(IDENTITY_RIGHT_AUTHENTICATE);
    /// Issue credentials.
    pub const ISSUE_CREDENTIAL: Self = Self(IDENTITY_RIGHT_ISSUE_CREDENTIAL);
    /// Revoke credentials.
    pub const REVOKE_CREDENTIAL: Self = Self(IDENTITY_RIGHT_REVOKE_CREDENTIAL);
    /// Open sessions.
    pub const OPEN_SESSION: Self = Self(IDENTITY_RIGHT_OPEN_SESSION);
    /// Close sessions.
    pub const CLOSE_SESSION: Self = Self(IDENTITY_RIGHT_CLOSE_SESSION);
    /// Process attestation subjects.
    pub const ATTEST: Self = Self(IDENTITY_RIGHT_ATTEST);
    /// Read identity-store records.
    pub const STORE_READ: Self = Self(IDENTITY_RIGHT_STORE_READ);
    /// Mutate identity-store records.
    pub const STORE_WRITE: Self = Self(IDENTITY_RIGHT_STORE_WRITE);
    /// Emit audit evidence.
    pub const AUDIT: Self = Self(IDENTITY_RIGHT_AUDIT);
    /// Administrative identity authority.
    pub const ADMIN: Self = Self(IDENTITY_RIGHT_ADMIN);
    /// Operator authority suitable for host-mode setup.
    pub const OPERATOR: Self = Self(
        IDENTITY_RIGHT_IDENTIFY
            | IDENTITY_RIGHT_AUTHENTICATE
            | IDENTITY_RIGHT_OPEN_SESSION
            | IDENTITY_RIGHT_CLOSE_SESSION
            | IDENTITY_RIGHT_STORE_READ,
    );
    /// Full authority used by tests and identity administration.
    pub const ADMINISTRATOR: Self = Self(IDENTITY_KNOWN_RIGHTS);

    /// Creates rights from raw bits after rejecting unknown bits.
    pub const fn from_bits(bits: u64) -> IdentityResult<Self> {
        if bits & !IDENTITY_KNOWN_RIGHTS != 0 {
            Err(IdentityError::ReservedBits)
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns raw rights bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if all required rights are present.
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Returns the union of two rights sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Fails closed when required rights are absent.
    pub const fn require(self, required: Self) -> IdentityResult<()> {
        if self.contains(required) {
            Ok(())
        } else {
            Err(IdentityError::AccessDenied)
        }
    }
}

/// Implementation maturity marker for generated repository metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentStatus {
    /// API is present as a draft skeleton.
    Draft,
    /// API is implemented enough for host-mode experimentation.
    Experimental,
    /// API is compatible and stable.
    Stable,
}

/// Stable component identity record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentInfo {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Current implementation status.
    pub status: ComponentStatus,
}

/// Returns stable component identity metadata.
pub const fn component_info() -> ComponentInfo {
    ComponentInfo {
        repository: REPOSITORY,
        version: VERSION,
        status: ComponentStatus::Experimental,
    }
}

/// Returns the repository name.
pub const fn repository_name() -> &'static str {
    REPOSITORY
}

/// Returns public module names.
pub fn module_names() -> &'static [&'static str] {
    MODULES
}

/// Compact root view of the identity crate contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityCatalog {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Feature bitmap.
    pub features: u64,
    /// Rights bitmap recognized by this crate version.
    pub rights: u64,
    /// Maximum principal label length.
    pub max_principal_label_len: usize,
    /// Maximum credential label length.
    pub max_credential_label_len: usize,
}

impl IdentityCatalog {
    /// Current identity catalog.
    pub const CURRENT: Self = Self {
        repository: REPOSITORY,
        version: VERSION,
        features: IDENTITY_KNOWN_FEATURES,
        rights: IDENTITY_KNOWN_RIGHTS,
        max_principal_label_len: MAX_PRINCIPAL_LABEL_LEN,
        max_credential_label_len: MAX_CREDENTIAL_LABEL_LEN,
    };

    /// Returns the current identity catalog.
    pub const fn current() -> Self {
        Self::CURRENT
    }

    /// Validates catalog metadata.
    pub const fn validate(self) -> IdentityResult<()> {
        if self.repository.is_empty() || self.version.is_empty() {
            return Err(IdentityError::MissingField);
        }
        if self.features & !IDENTITY_KNOWN_FEATURES != 0
            || self.rights & !IDENTITY_KNOWN_RIGHTS != 0
        {
            return Err(IdentityError::ReservedBits);
        }
        if self.max_principal_label_len == 0 || self.max_credential_label_len == 0 {
            return Err(IdentityError::Internal);
        }
        Ok(())
    }
}

/// Current identity catalog.
pub const IDENTITY_CATALOG: IdentityCatalog = IdentityCatalog::CURRENT;

/// Returns the current identity catalog.
pub const fn identity_catalog() -> IdentityCatalog {
    IdentityCatalog::CURRENT
}

/// Validates redaction state for a data class.
pub const fn validate_redaction(
    data_class: DataClass,
    redaction: RedactionState,
) -> IdentityResult<()> {
    match data_class {
        DataClass::Public => {
            if matches!(redaction, RedactionState::Public) {
                Ok(())
            } else {
                Err(IdentityError::InvalidRedaction)
            }
        }
        DataClass::Operational => {
            if matches!(redaction, RedactionState::Operational) {
                Ok(())
            } else {
                Err(IdentityError::InvalidRedaction)
            }
        }
        DataClass::Sensitive => {
            if matches!(
                redaction,
                RedactionState::SensitiveRedacted | RedactionState::SecretRedacted
            ) {
                Ok(())
            } else {
                Err(IdentityError::InvalidRedaction)
            }
        }
        DataClass::Secret => {
            if matches!(redaction, RedactionState::SecretRedacted) {
                Ok(())
            } else {
                Err(IdentityError::InvalidRedaction)
            }
        }
    }
}

/// Validates a stable identity label.
pub fn validate_identity_label(label: &str, max_len: usize) -> IdentityResult<()> {
    if label.is_empty() {
        return Err(IdentityError::MissingField);
    }
    if label.len() > max_len {
        return Err(IdentityError::FieldTooLong);
    }
    if !label.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.' | b'/')
    }) {
        return Err(IdentityError::InvalidLabel);
    }
    Ok(())
}
