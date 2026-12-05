#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// A stored value is not one fc-domain knows (a state or kind written by something else).
    #[error("stored value is not valid: {0}")]
    Corrupt(String),
    /// A lookup that may name only one row matched several.
    #[error("{0}")]
    Ambiguous(String),
    /// A name is already taken, or a row changed since the caller read it.
    #[error("{0}")]
    Conflict(String),
}

/// Turns a unique-constraint failure into [`StoreError::Conflict`] with `what` as its text; any other error stays itself.
pub(crate) fn conflict_if_unique(e: sqlx::Error, what: impl FnOnce() -> String) -> StoreError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => StoreError::Conflict(what()),
        _ => StoreError::Db(e),
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;
