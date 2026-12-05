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

/// SQLSTATE classes that mean "try again later" rather than "this is a bug": connection exceptions (08),
/// operator intervention (57P01 to 57P03), too many connections, lock timeout, serialization and deadlock.
fn retryable_code(code: &str) -> bool {
    code.starts_with("08") || matches!(code, "57P01" | "57P02" | "57P03" | "53300" | "55P03" | "40001" | "40P01")
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::WorkerCrashed => AppError::Unavailable(e.to_string()),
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
