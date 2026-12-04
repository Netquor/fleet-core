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
}

pub type Result<T> = std::result::Result<T, StoreError>;
