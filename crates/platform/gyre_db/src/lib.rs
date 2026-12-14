#![deny(missing_docs)]
//! The gyre PostgreSQL database: connecting, and the schema migrations in
//! `migrations/`, which are embedded in the binary.

pub use sqlx::PgPool;
use sqlx::{
    migrate::{MigrateError, Migrator},
    postgres::PgPoolOptions,
};

/// The schema migrations, applied in file name order.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Opens a connection pool to `database_url`.
pub async fn connect(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(10)
        .connect(database_url)
        .await
}

/// Applies every migration not yet applied.
pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    MIGRATOR.run(pool).await
}
