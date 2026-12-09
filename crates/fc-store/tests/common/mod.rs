#![allow(dead_code)]
use fc_domain::{Command, EnrollmentId, EnrollmentKind, Resolved};
use fc_store::PgPool;

/// A pool on DATABASE_URL with the migrations applied (every test does this; it must be safe to repeat and to race).
pub async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(30).connect(&url).await.unwrap();
    fc_store::migrate(&pool).await.unwrap();
    pool
}

/// A prefix no other test uses.
pub fn uniq(tag: &str) -> String {
    format!("{tag}-{}", uuid::Uuid::new_v4().simple())
}

pub fn id(s: &str) -> EnrollmentId {
    EnrollmentId(s.to_string())
}

pub fn device(s: &str) -> Resolved {
    Resolved { id: id(s), kind: EnrollmentKind::Device, parent: None }
}

pub fn user(device: &str, user: &str) -> Resolved {
    Resolved { id: id(&format!("{device}:{user}")), kind: EnrollmentKind::User, parent: Some(id(device)) }
}

pub fn command(uuid: &str) -> Command {
    Command { uuid: uuid.into(), request_type: "DeviceInformation".into(), payload: format!("plist-{uuid}").into_bytes(), queries: Vec::new(), correlation_id: String::new() }
}

/// Inserts bare enrollments in one statement.
pub async fn seed(pool: &PgPool, ids: &[EnrollmentId]) {
    let v: Vec<&str> = ids.iter().map(|i| i.as_str()).collect();
    sqlx::query("INSERT INTO enrollments (id, kind, enabled) SELECT i, 'device', true FROM unnest($1::text[]) i ON CONFLICT DO NOTHING")
        .bind(v)
        .execute(pool)
        .await
        .unwrap();
}
