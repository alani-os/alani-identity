//! Credential metadata and secret-material wrappers.
//!
//! This module intentionally stores credential fingerprints and metadata, not
//! raw secrets. Secret material is wrapped by [`CredentialSecret`], which does
//! not implement `Debug` or `Clone` and can clear mutable buffers when tests or
//! future providers are done with them.

use crate::principal::PrincipalId;
use crate::{
    validate_identity_label, validate_redaction, DataClass, IdentityError, IdentityResult,
    IdentityRights, RedactionState, IDENTITY_RIGHT_ATTEST, IDENTITY_RIGHT_AUTHENTICATE,
    IDENTITY_RIGHT_ISSUE_CREDENTIAL, IDENTITY_RIGHT_REVOKE_CREDENTIAL,
};

/// Maximum accepted credential label length.
pub const MAX_CREDENTIAL_LABEL_LEN: usize = 128;

/// Maximum accepted credential fingerprint label length.
pub const MAX_CREDENTIAL_FINGERPRINT_LEN: usize = 128;

/// Maximum secret material length accepted by the skeleton.
pub const MAX_CREDENTIAL_SECRET_LEN: usize = 4096;

/// Stable invalid credential identifier.
pub const INVALID_CREDENTIAL_ID: u64 = 0;

/// Stable credential identifier.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct CredentialId(pub u64);

impl CredentialId {
    /// Invalid placeholder identifier.
    pub const INVALID: Self = Self(INVALID_CREDENTIAL_ID);

    /// Creates a credential identifier.
    pub const fn new(raw: u64) -> IdentityResult<Self> {
        if raw == INVALID_CREDENTIAL_ID {
            Err(IdentityError::InvalidCredential)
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
        if self.0 == INVALID_CREDENTIAL_ID {
            Err(IdentityError::InvalidCredential)
        } else {
            Ok(())
        }
    }
}

/// Credential class.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialKind {
    /// Local password verifier or equivalent authentication proof.
    PasswordVerifier = 1,
    /// Opaque bearer token metadata.
    Token = 2,
    /// Public key credential.
    PublicKey = 3,
    /// Attestation report subject.
    AttestationReport = 4,
    /// Service credential for non-human principals.
    ServiceKey = 5,
    /// One-time recovery credential metadata.
    RecoveryCode = 6,
}

impl CredentialKind {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::PasswordVerifier => "password_verifier",
            Self::Token => "token",
            Self::PublicKey => "public_key",
            Self::AttestationReport => "attestation_report",
            Self::ServiceKey => "service_key",
            Self::RecoveryCode => "recovery_code",
        }
    }

    /// Rights required to use this credential class.
    pub const fn required_rights(self) -> IdentityRights {
        match self {
            Self::AttestationReport => IdentityRights(IDENTITY_RIGHT_ATTEST),
            _ => IdentityRights(IDENTITY_RIGHT_AUTHENTICATE),
        }
    }

    /// Returns `true` when credential changes are authority-changing.
    pub const fn is_authority_bearing(self) -> bool {
        matches!(
            self,
            Self::PasswordVerifier
                | Self::Token
                | Self::PublicKey
                | Self::ServiceKey
                | Self::RecoveryCode
        )
    }
}

/// Credential lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialState {
    /// Credential has been issued but is not active.
    Issued = 1,
    /// Credential can be used.
    Active = 2,
    /// Credential is suspended and must fail closed.
    Suspended = 3,
    /// Credential was revoked and must fail closed.
    Revoked = 4,
    /// Credential expired.
    Expired = 5,
}

impl CredentialState {
    /// Stable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    /// Returns `true` when this state allows authentication.
    pub const fn allows_authentication(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Credential metadata record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialRecord<'a> {
    /// Stable credential identifier.
    pub id: CredentialId,
    /// Principal this credential belongs to.
    pub principal: PrincipalId,
    /// Credential class.
    pub kind: CredentialKind,
    /// Lifecycle state.
    pub state: CredentialState,
    /// Stable credential label.
    pub label: &'a str,
    /// Principal, service, or authority that issued the credential.
    pub issuer: &'a str,
    /// Redacted verifier/public fingerprint.
    pub fingerprint: &'a str,
    /// Monotonic issued-at counter or timestamp.
    pub issued_at: u64,
    /// Optional expiration counter or timestamp. Zero means unspecified.
    pub expires_at: u64,
    /// Rights needed to use this credential.
    pub required_rights: IdentityRights,
    /// Sensitivity classification for metadata.
    pub data_class: DataClass,
    /// Redaction state for metadata export.
    pub redaction: RedactionState,
}

impl<'a> CredentialRecord<'a> {
    /// Creates an active credential metadata record.
    pub const fn new(
        id: CredentialId,
        principal: PrincipalId,
        kind: CredentialKind,
        label: &'a str,
        issuer: &'a str,
        fingerprint: &'a str,
    ) -> Self {
        Self {
            id,
            principal,
            kind,
            state: CredentialState::Active,
            label,
            issuer,
            fingerprint,
            issued_at: 0,
            expires_at: 0,
            required_rights: kind.required_rights(),
            data_class: DataClass::Sensitive,
            redaction: RedactionState::SensitiveRedacted,
        }
    }

    /// Updates lifecycle state.
    pub const fn with_state(mut self, state: CredentialState) -> Self {
        self.state = state;
        self
    }

    /// Updates issue and expiration counters.
    pub const fn with_times(mut self, issued_at: u64, expires_at: u64) -> Self {
        self.issued_at = issued_at;
        self.expires_at = expires_at;
        self
    }

    /// Updates required rights.
    pub const fn with_required_rights(mut self, required_rights: IdentityRights) -> Self {
        self.required_rights = required_rights;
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

    /// Returns `true` when this credential may authenticate.
    pub const fn allows_authentication(self) -> bool {
        self.state.allows_authentication()
    }

    /// Returns `true` when changes to this credential must be audited.
    pub const fn requires_audit(self) -> bool {
        self.kind.is_authority_bearing()
            || matches!(
                self.state,
                CredentialState::Suspended | CredentialState::Revoked | CredentialState::Expired
            )
    }

    /// Validates identifier, labels, temporal bounds, rights, and redaction.
    pub fn validate(self) -> IdentityResult<()> {
        self.id.validate()?;
        self.principal.validate()?;
        validate_identity_label(self.label, MAX_CREDENTIAL_LABEL_LEN)?;
        validate_identity_label(self.issuer, MAX_CREDENTIAL_LABEL_LEN)?;
        if self.fingerprint.is_empty() {
            return Err(IdentityError::MissingField);
        }
        if self.fingerprint.len() > MAX_CREDENTIAL_FINGERPRINT_LEN {
            return Err(IdentityError::FieldTooLong);
        }
        if self.expires_at != 0 && self.issued_at != 0 && self.expires_at <= self.issued_at {
            return Err(IdentityError::Expired);
        }
        IdentityRights::from_bits(self.required_rights.bits())?;
        validate_redaction(self.data_class, self.redaction)
    }

    /// Fails closed when the credential cannot authenticate.
    pub const fn require_usable(self, rights: IdentityRights) -> IdentityResult<()> {
        if matches!(self.state, CredentialState::Revoked) {
            return Err(IdentityError::Revoked);
        }
        if matches!(self.state, CredentialState::Expired) {
            return Err(IdentityError::Expired);
        }
        if !self.allows_authentication() {
            return Err(IdentityError::AccessDenied);
        }
        if rights.contains(self.required_rights) {
            Ok(())
        } else {
            Err(IdentityError::AccessDenied)
        }
    }
}

/// Secret credential material wrapper.
///
/// This type deliberately does not implement `Debug`, `Clone`, `Copy`, or
/// `PartialEq`. Callers should pass it directly to a reviewed crypto provider.
pub struct CredentialSecret<'a> {
    kind: CredentialKind,
    bytes: &'a mut [u8],
}

impl<'a> CredentialSecret<'a> {
    /// Wraps mutable secret material after length validation.
    pub fn new(kind: CredentialKind, bytes: &'a mut [u8]) -> IdentityResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_SECRET_LEN {
            return Err(IdentityError::InvalidSecret);
        }
        Ok(Self { kind, bytes })
    }

    /// Returns the credential kind associated with this secret.
    pub const fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// Returns the secret length without exposing bytes.
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the wrapper contains no bytes.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Clears the wrapped mutable bytes.
    pub fn clear(&mut self) {
        for byte in self.bytes.iter_mut() {
            *byte = 0;
        }
    }
}

/// Credential operation rights.
pub(crate) const ISSUE_RIGHTS: IdentityRights = IdentityRights(IDENTITY_RIGHT_ISSUE_CREDENTIAL);
pub(crate) const REVOKE_RIGHTS: IdentityRights = IdentityRights(IDENTITY_RIGHT_REVOKE_CREDENTIAL);

/// Credential module descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> CredentialDescriptor<'a> {
    /// Creates a credential component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}
