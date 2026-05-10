//! Principal identifiers and metadata.
//!
//! The security model requires principals for the kernel, runtime, agents,
//! operators, devices, services, and corpus contributors. This module owns the
//! dependency-free representation and validation rules for those subjects.

use crate::{
    validate_identity_label, validate_redaction, DataClass, IdentityError, IdentityResult,
    RedactionState,
};

/// Maximum accepted principal label length.
pub const MAX_PRINCIPAL_LABEL_LEN: usize = 128;

/// Stable invalid principal identifier.
pub const INVALID_PRINCIPAL_ID: u64 = 0;

/// Stable principal identifier.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct PrincipalId(pub u64);

impl PrincipalId {
    /// Invalid placeholder identifier.
    pub const INVALID: Self = Self(INVALID_PRINCIPAL_ID);

    /// Creates a principal identifier.
    pub const fn new(raw: u64) -> IdentityResult<Self> {
        if raw == INVALID_PRINCIPAL_ID {
            Err(IdentityError::InvalidPrincipal)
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
        if self.0 == INVALID_PRINCIPAL_ID {
            Err(IdentityError::InvalidPrincipal)
        } else {
            Ok(())
        }
    }
}

/// Principal class from the security model.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalKind {
    /// Kernel authority.
    Kernel = 1,
    /// Userspace runtime service.
    Runtime = 2,
    /// Agent process or cognitive worker.
    Agent = 3,
    /// Human operator identity.
    Operator = 4,
    /// Hardware or virtual device identity.
    Device = 5,
    /// System or application service identity.
    Service = 6,
    /// Corpus contributor identity.
    CorpusContributor = 7,
    /// Package or release signing identity.
    PackageSigner = 8,
}

impl PrincipalKind {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Runtime => "runtime",
            Self::Agent => "agent",
            Self::Operator => "operator",
            Self::Device => "device",
            Self::Service => "service",
            Self::CorpusContributor => "corpus_contributor",
            Self::PackageSigner => "package_signer",
        }
    }

    /// Returns `true` when records of this kind change system authority.
    pub const fn is_authority_bearing(self) -> bool {
        matches!(
            self,
            Self::Kernel | Self::Runtime | Self::Operator | Self::Service | Self::PackageSigner
        )
    }
}

/// Trust domain crossed by a principal.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustDomain {
    /// Kernel-internal trust domain.
    Kernel = 1,
    /// Runtime userspace trust domain.
    Runtime = 2,
    /// Agent workload trust domain.
    Agent = 3,
    /// Device or firmware trust domain.
    Device = 4,
    /// External contributor/operator trust domain.
    External = 5,
}

impl TrustDomain {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Runtime => "runtime",
            Self::Agent => "agent",
            Self::Device => "device",
            Self::External => "external",
        }
    }
}

/// Principal lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalState {
    /// Record has been declared but cannot authenticate yet.
    Pending = 1,
    /// Record is active.
    Active = 2,
    /// Record is administratively disabled.
    Disabled = 3,
    /// Record has been revoked and must fail closed.
    Revoked = 4,
    /// Record has been archived and is read-only evidence.
    Archived = 5,
}

impl PrincipalState {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Revoked => "revoked",
            Self::Archived => "archived",
        }
    }

    /// Returns `true` when this state allows authentication.
    pub const fn allows_authentication(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Principal metadata record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrincipalRecord<'a> {
    /// Stable principal identifier.
    pub id: PrincipalId,
    /// Stable principal label.
    pub label: &'a str,
    /// Principal class.
    pub kind: PrincipalKind,
    /// Trust domain this principal belongs to.
    pub domain: TrustDomain,
    /// Lifecycle state.
    pub state: PrincipalState,
    /// Human-readable display name or public alias.
    pub display_name: &'a str,
    /// Authentication epoch used to invalidate older sessions.
    pub auth_epoch: u64,
    /// Sensitivity classification for metadata.
    pub data_class: DataClass,
    /// Redaction state for metadata export.
    pub redaction: RedactionState,
}

impl<'a> PrincipalRecord<'a> {
    /// Creates an active principal record with conservative metadata defaults.
    pub const fn new(
        id: PrincipalId,
        label: &'a str,
        kind: PrincipalKind,
        domain: TrustDomain,
    ) -> Self {
        Self {
            id,
            label,
            kind,
            domain,
            state: PrincipalState::Active,
            display_name: label,
            auth_epoch: 0,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
        }
    }

    /// Creates the kernel principal.
    pub const fn kernel(id: PrincipalId) -> Self {
        Self::new(id, "kernel", PrincipalKind::Kernel, TrustDomain::Kernel)
    }

    /// Updates lifecycle state.
    pub const fn with_state(mut self, state: PrincipalState) -> Self {
        self.state = state;
        self
    }

    /// Updates display name.
    pub const fn with_display_name(mut self, display_name: &'a str) -> Self {
        self.display_name = display_name;
        self
    }

    /// Updates authentication epoch.
    pub const fn with_auth_epoch(mut self, auth_epoch: u64) -> Self {
        self.auth_epoch = auth_epoch;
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

    /// Returns `true` when this principal can authenticate.
    pub const fn allows_authentication(self) -> bool {
        self.state.allows_authentication()
    }

    /// Returns `true` when changes to this principal must be audited.
    pub const fn requires_audit(self) -> bool {
        self.kind.is_authority_bearing()
            || matches!(
                self.state,
                PrincipalState::Disabled | PrincipalState::Revoked
            )
    }

    /// Validates identifier, labels, state, and redaction metadata.
    pub fn validate(self) -> IdentityResult<()> {
        self.id.validate()?;
        validate_identity_label(self.label, MAX_PRINCIPAL_LABEL_LEN)?;
        if self.display_name.is_empty() {
            return Err(IdentityError::MissingField);
        }
        if self.display_name.len() > MAX_PRINCIPAL_LABEL_LEN {
            return Err(IdentityError::FieldTooLong);
        }
        validate_redaction(self.data_class, self.redaction)
    }

    /// Fails closed if the principal cannot authenticate.
    pub const fn require_active(self) -> IdentityResult<()> {
        if self.allows_authentication() {
            Ok(())
        } else if matches!(self.state, PrincipalState::Revoked) {
            Err(IdentityError::Revoked)
        } else {
            Err(IdentityError::AccessDenied)
        }
    }
}

/// Fixed-capacity principal table for local stores and host-mode tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalSet<'a, const N: usize> {
    records: [Option<PrincipalRecord<'a>>; N],
    len: usize,
}

impl<'a, const N: usize> PrincipalSet<'a, N> {
    /// Creates an empty principal set.
    pub const fn new() -> Self {
        Self {
            records: [None; N],
            len: 0,
        }
    }

    /// Returns record count.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns all backing slots.
    pub const fn slots(&self) -> &[Option<PrincipalRecord<'a>>; N] {
        &self.records
    }

    /// Adds a principal record.
    pub fn insert(&mut self, record: PrincipalRecord<'a>) -> IdentityResult<()> {
        record.validate()?;
        if self.get(record.id).is_some()
            || self
                .records
                .iter()
                .flatten()
                .any(|existing| existing.label == record.label)
        {
            return Err(IdentityError::DuplicatePrincipal);
        }
        let slot = self
            .records
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(IdentityError::CapacityExceeded)?;
        *slot = Some(record);
        self.len += 1;
        Ok(())
    }

    /// Returns a principal by identifier.
    pub fn get(&self, id: PrincipalId) -> Option<PrincipalRecord<'a>> {
        self.records
            .iter()
            .flatten()
            .copied()
            .find(|record| record.id == id)
    }

    /// Returns a principal by label.
    pub fn get_by_label(&self, label: &str) -> Option<PrincipalRecord<'a>> {
        self.records
            .iter()
            .flatten()
            .copied()
            .find(|record| record.label == label)
    }

    /// Updates a principal state.
    pub fn set_state(&mut self, id: PrincipalId, state: PrincipalState) -> IdentityResult<()> {
        let record = self
            .records
            .iter_mut()
            .flatten()
            .find(|record| record.id == id)
            .ok_or(IdentityError::PrincipalNotFound)?;
        record.state = state;
        Ok(())
    }
}

impl<const N: usize> Default for PrincipalSet<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Principal module descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> PrincipalDescriptor<'a> {
    /// Creates a principal component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}
