//! Authoritative authentication and session authorization helpers.
//!
//! Account status is deliberately not copied into access tokens. A token is
//! only a cryptographic proof of the claims it carries; the current user row
//! and the current session row remain the source of truth for authorization.

use crate::common::errors::{AppError, AppResult};
use crate::common::jwt::{self, AccessTokenClaims};
use crate::modules::{sessions, users};
use crate::AppState;

/// The only account status that is allowed to authenticate or use protected
/// authenticated functionality.
pub(crate) const ACTIVE_STATUS: &str = "active";

/// Authenticated context returned by the active-only live-session helper.
#[derive(Debug)]
pub(crate) struct LiveSessionContext {
    pub(crate) claims: AccessTokenClaims,
    pub(crate) session: sessions::repository::SessionRow,
    pub(crate) user: users::repository::UserRow,
}

/// Authenticated context for credential-destruction operations. This is kept
/// separate from LiveSessionContext so callers cannot accidentally make the
/// active-status requirement optional for protected access.
#[derive(Debug)]
pub(crate) struct RevocationSessionContext {
    pub(crate) claims: AccessTokenClaims,
}

/// Return whether a persisted status is the one explicitly allowed value.
pub(crate) fn is_active_status(status: &str) -> bool {
    status == ACTIVE_STATUS
}

/// Return whether the current persisted account row is eligible for the
/// active-only policy without choosing a public error contract.
pub(crate) fn is_active_user(user: &users::repository::UserRow) -> bool {
    is_active_status(&user.status)
}

/// Apply the single positive status check with a caller-specific generic
/// error. Callers choose the existing public contract, never a status-specific
/// error or a configurable bypass flag.
pub(crate) fn require_active(
    user: &users::repository::UserRow,
    failure: AppError,
) -> AppResult<()> {
    if is_active_user(user) {
        Ok(())
    } else {
        Err(failure)
    }
}

/// Gate a resolved account before authentication or a new authentication
/// challenge is created.
pub(crate) fn require_authentication_eligibility(
    user: &users::repository::UserRow,
) -> AppResult<()> {
    require_active(
        user,
        AppError::Authentication("invalid credentials".into()),
    )
}

/// Gate a resolved account before a refresh rotation creates replacement
/// credentials.
pub(crate) fn require_refresh_eligibility(
    user: &users::repository::UserRow,
) -> AppResult<()> {
    require_active(
        user,
        AppError::Authentication("invalid refresh token".into()),
    )
}

fn invalid_session() -> AppError {
    AppError::Authentication("invalid or expired session".into())
}

fn decode_access_token(state: &AppState, access_token: &str) -> AppResult<AccessTokenClaims> {
    jwt::decode_access_token(access_token, &state.jwt_access_secret)
        .map_err(|_| AppError::Authentication("invalid or expired access token".into()))
}

/// Require a valid JWT, a live session owned by the JWT subject, an existing
/// user, and the exact active account status.
pub(crate) async fn require_live_session(
    state: &AppState,
    access_token: &str,
) -> AppResult<LiveSessionContext> {
    let claims = decode_access_token(state, access_token)?;
    let session = sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(invalid_session)?;

    if claims.sub != session.user_id {
        return Err(invalid_session());
    }

    let user = users::repository::find_user_by_id(&state.db, session.user_id)
        .await?
        .ok_or_else(invalid_session)?;

    require_active(&user, invalid_session())?;

    Ok(LiveSessionContext {
        claims,
        session,
        user,
    })
}

/// Require a valid JWT, a live session, and subject/session ownership for
/// credential-destruction operations. Account status is intentionally not
/// checked here.
pub(crate) async fn require_revocation_session(
    state: &AppState,
    access_token: &str,
) -> AppResult<RevocationSessionContext> {
    let claims = decode_access_token(state, access_token)?;
    let session = sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(invalid_session)?;

    if claims.sub != session.user_id {
        return Err(invalid_session());
    }

    Ok(RevocationSessionContext { claims })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_active_status_is_eligible() {
        assert!(is_active_status("active"));
        for status in ["pending_verification", "disabled", "locked", "unknown"] {
            assert!(!is_active_status(status));
        }
    }
}
