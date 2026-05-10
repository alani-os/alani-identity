//! Session model and lifecycle helpers.
//!
//! Sessions bind active principals to verified credentials, rights, trace
//! context, and audit-critical lifecycle transitions. The skeleton is explicit
//! about fail-closed states and reserved flag bits.

use crate::credential::CredentialId;
use crate::principal::PrincipalId;
use crate::{
    validate_redaction, DataClass, IdentityError, IdentityResult, IdentityRights, RedactionState,
    TraceContext, IDENTITY_RIGHT_CLOSE_SESSION, IDENTITY_RIGHT_OPEN_SESSION,
};

/// Stable invalid session identifier.
pub const INVALID_SESSION_ID: u64 = 0;

/// Known session flag bits.
pub const SESSION_FLAG_INTERACTIVE: u64 = 1 << 0;
/// Session holds elevated identity authority.
pub const SESSION_FLAG_PRIVILEGED: u64 = 1 << 1;
/// Session should survive short-lived runtime restarts.
pub const SESSION_FLAG_PERSISTENT: u64 = 1 << 2;
/// Session is bound to attestation evidence.
pub const SESSION_FLAG_ATTESTED: u64 = 1 << 3;
/// Session lifecycle must emit audit evidence.
pub const SESSION_FLAG_AUDIT_REQUIRED: u64 = 1 << 4;
/// Session originated from a remote boundary.
pub const SESSION_FLAG_REMOTE: u64 = 1 << 5;

/// All session flags known by this crate version.
pub const SESSION_KNOWN_FLAGS: u64 = SESSION_FLAG_INTERACTIVE
    | SESSION_FLAG_PRIVILEGED
    | SESSION_FLAG_PERSISTENT
    | SESSION_FLAG_ATTESTED
    | SESSION_FLAG_AUDIT_REQUIRED
    | SESSION_FLAG_REMOTE;

/// Stable session identifier.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct SessionId(pub u64);

impl SessionId {
    /// Invalid placeholder identifier.
    pub const INVALID: Self = Self(INVALID_SESSION_ID);

    /// Creates a session identifier.
    pub const fn new(raw: u64) -> IdentityResult<Self> {
        if raw == INVALID_SESSION_ID {
            Err(IdentityError::InvalidSession)
        } else {
            Ok(Self(raw))
        }
    }

    /// Returns raw identifier bits.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Validates this identifier.
    pub const fn validate(self) -> IdentityResult<()> {
        if self.0 == INVALID_SESSION_ID {
            Err(IdentityError::InvalidSession)
        } else {
            Ok(())
        }
    }
}

/// Session scope.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionScope {
    /// Kernel-owned session.
    Kernel = 1,
    /// Runtime service session.
    Runtime = 2,
    /// Human operator session.
    Operator = 3,
    /// Service-to-service session.
    Service = 4,
    /// Agent workload session.
    Agent = 5,
    /// Device attestation session.
    Device = 6,
}

impl SessionScope {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Runtime => "runtime",
            Self::Operator => "operator",
            Self::Service => "service",
            Self::Agent => "agent",
            Self::Device => "device",
        }
    }
}

/// Session lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    /// Session is being created.
    Pending = 1,
    /// Session may authorize operations.
    Active = 2,
    /// Session is temporarily locked.
    Locked = 3,
    /// Session expired.
    Expired = 4,
    /// Session was revoked.
    Revoked = 5,
    /// Session was closed.
    Closed = 6,
}

impl SessionState {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Locked => "locked",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Closed => "closed",
        }
    }

    /// Returns `true` when the session may authorize operations.
    pub const fn is_authorizing(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Session flag bitmap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionFlags(pub u64);

impl SessionFlags {
    /// No flags.
    pub const NONE: Self = Self(0);
    /// Interactive session.
    pub const INTERACTIVE: Self = Self(SESSION_FLAG_INTERACTIVE);
    /// Privileged session.
    pub const PRIVILEGED: Self = Self(SESSION_FLAG_PRIVILEGED);
    /// Persistent session.
    pub const PERSISTENT: Self = Self(SESSION_FLAG_PERSISTENT);
    /// Attested session.
    pub const ATTESTED: Self = Self(SESSION_FLAG_ATTESTED);
    /// Audit-required session.
    pub const AUDIT_REQUIRED: Self = Self(SESSION_FLAG_AUDIT_REQUIRED);
    /// Remote-originated session.
    pub const REMOTE: Self = Self(SESSION_FLAG_REMOTE);

    /// Creates flags from raw bits after rejecting unknown bits.
    pub const fn from_bits(bits: u64) -> IdentityResult<Self> {
        if bits & !SESSION_KNOWN_FLAGS != 0 {
            Err(IdentityError::ReservedBits)
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns raw flag bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if all required flags are present.
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Returns the union of two flag sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Session metadata record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionRecord {
    /// Stable session identifier.
    pub id: SessionId,
    /// Principal bound to the session.
    pub principal: PrincipalId,
    /// Credential used to open the session, if any.
    pub credential: Option<CredentialId>,
    /// Session scope.
    pub scope: SessionScope,
    /// Lifecycle state.
    pub state: SessionState,
    /// Session flags.
    pub flags: SessionFlags,
    /// Rights granted to this session.
    pub rights: IdentityRights,
    /// Authentication epoch captured when opened.
    pub auth_epoch: u64,
    /// Monotonic issued-at counter or timestamp.
    pub issued_at: u64,
    /// Last observed activity counter or timestamp.
    pub last_seen: u64,
    /// Optional expiration counter or timestamp. Zero means unspecified.
    pub expires_at: u64,
    /// Sensitivity classification for metadata.
    pub data_class: DataClass,
    /// Redaction state for metadata export.
    pub redaction: RedactionState,
    /// Trace context propagated from the opening operation.
    pub trace: TraceContext,
}

impl SessionRecord {
    /// Creates an active session record with no credential binding.
    pub const fn new(
        id: SessionId,
        principal: PrincipalId,
        scope: SessionScope,
        rights: IdentityRights,
    ) -> Self {
        Self {
            id,
            principal,
            credential: None,
            scope,
            state: SessionState::Active,
            flags: SessionFlags::AUDIT_REQUIRED,
            rights,
            auth_epoch: 0,
            issued_at: 0,
            last_seen: 0,
            expires_at: 0,
            data_class: DataClass::Sensitive,
            redaction: RedactionState::SensitiveRedacted,
            trace: TraceContext::EMPTY,
        }
    }

    /// Binds a credential identifier.
    pub const fn with_credential(mut self, credential: CredentialId) -> Self {
        self.credential = Some(credential);
        self
    }

    /// Updates lifecycle state.
    pub const fn with_state(mut self, state: SessionState) -> Self {
        self.state = state;
        self
    }

    /// Updates flags.
    pub const fn with_flags(mut self, flags: SessionFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Updates authentication epoch.
    pub const fn with_auth_epoch(mut self, auth_epoch: u64) -> Self {
        self.auth_epoch = auth_epoch;
        self
    }

    /// Updates temporal counters.
    pub const fn with_times(mut self, issued_at: u64, last_seen: u64, expires_at: u64) -> Self {
        self.issued_at = issued_at;
        self.last_seen = last_seen;
        self.expires_at = expires_at;
        self
    }

    /// Updates trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Updates data classification and redaction state.
    pub const fn with_redaction(
        mut self,
        data_class: DataClass,
        redaction: RedactionState,
    ) -> Self {
        self.data_class = data_class;
        self.redaction = redaction;
        self
    }

    /// Returns `true` when session lifecycle should emit audit evidence.
    pub const fn requires_audit(self) -> bool {
        self.flags.contains(SessionFlags::AUDIT_REQUIRED)
            || self.flags.contains(SessionFlags::PRIVILEGED)
            || matches!(
                self.state,
                SessionState::Locked
                    | SessionState::Expired
                    | SessionState::Revoked
                    | SessionState::Closed
            )
    }

    /// Validates identifiers, flags, rights, times, trace, and redaction.
    pub fn validate(self) -> IdentityResult<()> {
        self.id.validate()?;
        self.principal.validate()?;
        if let Some(credential) = self.credential {
            credential.validate()?;
        }
        SessionFlags::from_bits(self.flags.bits())?;
        IdentityRights::from_bits(self.rights.bits())?;
        if self.expires_at != 0 && self.issued_at != 0 && self.expires_at <= self.issued_at {
            return Err(IdentityError::Expired);
        }
        self.trace.validate()?;
        validate_redaction(self.data_class, self.redaction)
    }

    /// Fails closed when session state or rights do not authorize an operation.
    pub const fn authorize(self, required: IdentityRights) -> IdentityResult<()> {
        if matches!(self.state, SessionState::Revoked) {
            return Err(IdentityError::Revoked);
        }
        if matches!(self.state, SessionState::Expired) {
            return Err(IdentityError::Expired);
        }
        if matches!(self.state, SessionState::Closed) {
            return Err(IdentityError::Closed);
        }
        if !self.state.is_authorizing() {
            return Err(IdentityError::AccessDenied);
        }
        self.rights.require(required)
    }
}

/// Rights required to open sessions.
pub(crate) const OPEN_SESSION_RIGHTS: IdentityRights = IdentityRights(IDENTITY_RIGHT_OPEN_SESSION);

/// Rights required to close sessions.
pub(crate) const CLOSE_SESSION_RIGHTS: IdentityRights =
    IdentityRights(IDENTITY_RIGHT_CLOSE_SESSION);

/// Session module descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> SessionDescriptor<'a> {
    /// Creates a session component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}
