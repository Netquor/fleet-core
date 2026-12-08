use fc_domain::DomainError;
use fc_store::StoreError;

/// What a use case can fail with, in the terms the edge needs to pick an HTTP status or Connect code.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// The certificate is not accepted for this enrollment (401/403, `unauthenticated`/`permission_denied`).
    #[error("certificate not accepted: {0}")]
    Unauthorized(String),
    #[error("not found: {0}")]
    NotFound(String),
    /// A name is taken, or the thing changed since the caller read it (409, `already_exists` or `aborted`).
    #[error("{0}")]
    Conflict(String),
    /// The request is malformed or breaks a protocol rule (400, `invalid_argument`).
    #[error("{0}")]
    Invalid(String),
    /// The request is well-formed but cannot be stored: a rule that cannot be understood, a rollout that cannot exist,
    /// a declaration with no object (422, `invalid_argument` with the `unprocessable` marker and the HTTP status 422).
    #[error("{0}")]
    Unprocessable(String),
    /// The server is not set up for this yet: a setting is missing, or there is no push certificate or authority
    /// (503, `failed_precondition`). The message says what to do and is safe to show.
    #[error("{0}")]
    NotConfigured(String),
    /// The database is down, unreachable, out of connections or timed out (503, `unavailable`). Worth a retry.
    #[error("service unavailable: {0}")]
    Unavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// SQLSTATEs that mean "try again later" rather than "this is a bug", besides the failover faults of
/// [`fc_store::health::Fault`] (connection exceptions, server shutdown, a read-only server): too many connections,
/// lock timeout, serialization failure and deadlock.
fn retryable_code(code: &str) -> bool {
    matches!(code, "53300" | "55P03" | "40001" | "40P01")
}

/// What the database being mid-failover looks like to a caller is the same as what an exhausted pool looks like:
/// `Unavailable`, which the edge answers 503 with a jittered `Retry-After` (devices) or `unavailable` (the management
/// API). A failover fault also retires the connections opened before it (see [`fc_store::health`]).
impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        if let Some(fault) = fc_store::health::fault_of(&e) {
            fc_store::health::note_fault(fault);
            return AppError::Unavailable(e.to_string());
        }
        match &e {
            sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => AppError::Unavailable(e.to_string()),
            sqlx::Error::Database(d) if d.code().is_some_and(|c| retryable_code(&c)) => AppError::Unavailable(e.to_string()),
            _ => AppError::Internal(e.to_string()),
        }
    }
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Db(e) => e.into(),
            StoreError::Ambiguous(m) => AppError::Invalid(m),
            StoreError::Conflict(m) => AppError::Conflict(m),
            other => AppError::Internal(other.to_string()),
        }
    }
}

impl From<DomainError> for AppError {
    fn from(e: DomainError) -> Self {
        AppError::Invalid(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    /// A database error with a chosen SQLSTATE.
    #[derive(Debug)]
    struct Pg(&'static str);

    impl std::fmt::Display for Pg {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "SQLSTATE {}", self.0)
        }
    }

    impl std::error::Error for Pg {}

    impl sqlx::error::DatabaseError for Pg {
        fn message(&self) -> &str {
            "refused"
        }
        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.0))
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn app_error(code: &'static str) -> AppError {
        sqlx::Error::Database(Box::new(Pg(code))).into()
    }

    #[test]
    fn what_a_failover_does_to_a_request_is_unavailable_never_internal() {
        // A write refused by a demoted primary, a server going down, one that cannot take connections, a dead connection.
        for code in ["25006", "57P01", "57P03", "08006", "08003", "53300", "40001"] {
            assert!(matches!(app_error(code), AppError::Unavailable(_)), "{code}");
        }
        let reset = sqlx::Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));
        assert!(matches!(AppError::from(reset), AppError::Unavailable(_)));
        assert!(matches!(AppError::from(sqlx::Error::PoolTimedOut), AppError::Unavailable(_)));
    }

    #[test]
    fn an_ordinary_database_error_is_still_internal() {
        assert!(matches!(app_error("42P01"), AppError::Internal(_)));
        assert!(matches!(app_error("23503"), AppError::Internal(_)));
    }
}
