//! Users in PostgreSQL (`users` table).

use auth_core::{
    models::{GoogleProfile, User, UserId},
    ports::UserRepo,
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// The user store over a PostgreSQL pool.
#[derive(Clone)]
pub struct PgUserRepo {
    pool: PgPool,
}

impl PgUserRepo {
    /// A store using `pool`.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    email: String,
    name: Option<String>,
    avatar_url: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<UserRow> for User {
    fn from(row: UserRow) -> Self {
        Self {
            id: UserId(row.id),
            email: row.email,
            name: row.name,
            avatar_url: row.avatar_url,
            created_at: row.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct UpsertedUserRow {
    #[sqlx(flatten)]
    user: UserRow,
    inserted: bool,
}

impl UserRepo for PgUserRepo {
    type Err = sqlx::Error;

    async fn upsert_google_user(
        &self,
        new_id: UserId,
        profile: &GoogleProfile,
    ) -> Result<(User, bool), sqlx::Error> {
        // One statement, so two simultaneous first sign-ins cannot create
        // two users. `xmax = 0` holds only for a row this statement inserted.
        let row: UpsertedUserRow = sqlx::query_as(
            "INSERT INTO users (id, google_subject, email, name, avatar_url)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (google_subject) DO UPDATE
                SET email = EXCLUDED.email,
                    name = EXCLUDED.name,
                    avatar_url = EXCLUDED.avatar_url,
                    updated_at = now()
             RETURNING id, email, name, avatar_url, created_at, (xmax = 0) AS inserted",
        )
        .bind(new_id.0)
        .bind(&profile.subject)
        .bind(&profile.email)
        .bind(&profile.name)
        .bind(&profile.picture)
        .fetch_one(&self.pool)
        .await?;

        Ok((row.user.into(), row.inserted))
    }

    async fn find_by_id(&self, id: UserId) -> Result<Option<User>, sqlx::Error> {
        let row: Option<UserRow> = sqlx::query_as(
            "SELECT id, email, name, avatar_url, created_at FROM users WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(User::from))
    }
}
