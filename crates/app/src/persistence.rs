//! Use-case-specific port traits for atomic persistence operations.
//!
//! Each trait encapsulates exactly one transactional operation. Infrastructure
//! implementations open a database transaction, set the required tenant context
//! via SET LOCAL, perform all mutations, and commit — the app crate never touches
//! transaction objects or SQL.

use std::future::Future;

use domain::auth::{
    AuthEvent, ConsumeChallengeOutput, RegistrationInput, RegistrationOutput, RotateInput,
    RotateOutput, SelectionChallengeInput, SessionInput, SessionOutput, SwitchInput, SwitchOutput,
};

use crate::error::AppError;

/// Atomically creates a new user, business, role scaffold, and initial refresh session
/// in a single transaction. All 8 records (user, business, membership, role,
/// role_permissions, membership_roles, refresh_session, audit_log) are written or
/// none are. Phone uniqueness violation maps to `AuthError::PhoneAlreadyRegistered`.
pub trait RegisterPersistence: Send + Sync {
    fn create_registration(
        &self,
        input: RegistrationInput,
    ) -> impl Future<Output = Result<RegistrationOutput, AppError>> + Send;
}

/// Atomically verifies the membership, loads the access policy, inserts a refresh
/// session, and writes a tenant audit log entry in a single transaction. Called
/// after user identity and password are verified in the app layer.
pub trait CreateSessionPersistence: Send + Sync {
    fn create_session(
        &self,
        input: SessionInput,
    ) -> impl Future<Output = Result<SessionOutput, AppError>> + Send;
}

/// Atomically rotates a refresh session: SELECT FOR UPDATE on the old session,
/// load membership, insert the new session, mark the old one revoked, and write
/// a tenant audit log entry — all in one transaction. Concurrent rotation attempts
/// on the same session serialise safely under the row lock.
pub trait RotateRefreshPersistence: Send + Sync {
    fn rotate_refresh(
        &self,
        input: RotateInput,
    ) -> impl Future<Output = Result<RotateOutput, AppError>> + Send;
}

/// Logs a pre-auth or session management event to the global auth_events table.
/// No tenant context required; failures are best-effort and do not abort the
/// calling operation.
pub trait AuthEventLogger: Send + Sync {
    fn log_event(&self, event: AuthEvent) -> impl Future<Output = Result<(), AppError>> + Send;
}

/// Atomically switches a user from one business to another in a single transaction:
///
/// 1. Sets `app.current_business_id = old_business_id` and revokes the old refresh family.
/// 2. Sets `app.current_business_id = new_business_id`, validates target membership,
///    loads the access policy, inserts the new refresh session, and writes an audit log.
///
/// Failure before step 2 leaves the old family intact (no inconsistency). Failure
/// during step 2 rolls back atomically — the old family revocation is also undone.
pub trait SwitchBusinessPersistence: Send + Sync {
    fn switch_business(
        &self,
        input: SwitchInput,
    ) -> impl Future<Output = Result<SwitchOutput, AppError>> + Send;
}

/// Issues and atomically consumes single-use business selection challenges stored
/// in the `selection_challenges` table (no RLS, no tenant context required).
pub trait SelectionChallengePersistence: Send + Sync {
    /// Inserts a new challenge row.
    fn issue_challenge(
        &self,
        input: SelectionChallengeInput,
    ) -> impl Future<Output = Result<(), AppError>> + Send;

    /// Resolve identity only. Session creation must atomically claim the challenge.
    fn resolve_challenge(
        &self,
        hash: &str,
    ) -> impl Future<Output = Result<Option<ConsumeChallengeOutput>, AppError>> + Send;
    /// Atomically marks the challenge consumed via UPDATE CTE.
    /// Returns `None` if the challenge is expired, already consumed, or not found.
    fn consume_challenge(
        &self,
        challenge_hash: &str,
    ) -> impl Future<Output = Result<Option<ConsumeChallengeOutput>, AppError>> + Send;
}
