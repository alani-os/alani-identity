# alani-identity

Principals, users, service identities, credentials, local identity store, session model, and attestation subjects.

| Field | Value |
|---|---|
| Tier | MVK required |
| Owner | Security team |
| Aliases | None |
| Architectural dependencies | `alani-abi`, `alani-protocol`, `alani-security`, `alani-audit` |

## Scope

This crate owns the identity metadata boundary while sibling repositories stabilize their public APIs. The current skeleton is dependency-free and `no_std` compatible, with fixed-capacity host-mode structures for:

- Principal identifiers, kinds, trust domains, lifecycle state, and validation.
- Credential metadata, fingerprints, lifecycle state, and a secret-material wrapper that avoids accidental debug output.
- Session records, flags, trace context, and fail-closed authorization checks.
- Local identity-store operations that require explicit rights and emit audit-record metadata for authority-changing mutations.

## Safety Model

Security-sensitive operations fail closed. Unknown rights or session flag bits are rejected, principals and credentials are validated before storage, revoked or expired credentials cannot authenticate, and store mutations require audit authority. Diagnostic metadata carries `DataClass` and `RedactionState` fields so sensitive and secret values can be redacted before export.

## Quick Start

```bash
cargo fmt -- --check
cargo test --all-features
cargo test --no-default-features
cargo check --no-default-features
cargo clippy --all-features -- -D warnings
```

Keep public API changes synchronized with `docs/repositories/alani-identity.md`, Doc 15, Doc 16, Doc 18, Doc 42, Doc 43, and Doc 63 in `alani-spec`.
