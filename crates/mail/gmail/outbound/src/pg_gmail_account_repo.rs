//! Connected mailboxes in PostgreSQL (`gmail_accounts`). The address and the
//! refresh token are encrypted here, before they reach the database.

use chrono::{DateTime, Utc};
use gmail_core::{
    models::{GmailAccount, Secret, StoredAccount},
    ports::GmailAccountRepo,
};
use gyre_crypto::{Cipher, DecryptError};
use sqlx::PgPool;
use uuid::Uuid;

/// Why the store failed. Never includes a token or an address.
#[derive(Debug, thiserror::Error)]
pub enum GmailRepoError {
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// A stored value didn't decrypt (wrong key, or it was altered or moved).
    #[error("stored Gmail value didn't decrypt: {0}")]
    Decrypt(#[from] DecryptError),
}

/// The mailbox store over a PostgreSQL pool, encrypting with `cipher`.
#[derive(Clone)]
pub struct PgGmailAccountRepo {
    pool: PgPool,
    cipher: Cipher,
}

impl PgGmailAccountRepo {
    /// A store using `pool` and `cipher`.
    pub fn new(pool: PgPool, cipher: Cipher) -> Self {
        Self { pool, cipher }
    }
}

/// Binds each encrypted value to its user and column: a value copied to
/// another row or column fails to decrypt.
fn context(user_id: Uuid, column: &str) -> String {
    format!("gmail.account:{user_id}:{column}")
}

#[derive(sqlx::FromRow)]
struct Row {
    email_enc: Vec<u8>,
    refresh_token_enc: Vec<u8>,
    connected_at: DateTime<Utc>,
    needs_reconnect: bool,
}

impl GmailAccountRepo for PgGmailAccountRepo {
    type Err = GmailRepoError;

    async fn upsert(
        &self,
        user_id: Uuid,
        email: &str,
        refresh_token: &Secret,
    ) -> Result<GmailAccount, GmailRepoError> {
        let email_enc = self.cipher.encrypt_str(email, &context(user_id, "email"));
        let token_enc = self
            .cipher
            .encrypt_str(refresh_token.expose(), &context(user_id, "refresh_token"));

        let (connected_at, needs_reconnect): (DateTime<Utc>, bool) = sqlx::query_as(
            "INSERT INTO gmail_accounts (user_id, email_enc, refresh_token_enc)
             VALUES ($1, $2, $3)
             ON CONFLICT (user_id) DO UPDATE
                SET email_enc = EXCLUDED.email_enc,
                    refresh_token_enc = EXCLUDED.refresh_token_enc,
                    connected_at = now(),
                    updated_at = now(),
                    needs_reconnect = false
             RETURNING connected_at, needs_reconnect",
        )
        .bind(user_id)
        .bind(email_enc)
        .bind(token_enc)
        .fetch_one(&self.pool)
        .await?;

        Ok(GmailAccount {
            user_id,
            email: email.to_owned(),
            connected_at,
            needs_reconnect,
            wrong_account: false,
        })
    }

    async fn find(&self, user_id: Uuid) -> Result<Option<StoredAccount>, GmailRepoError> {
        let row: Option<Row> = sqlx::query_as(
            "SELECT email_enc, refresh_token_enc, connected_at, needs_reconnect
             FROM gmail_accounts WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|row| {
            Ok(StoredAccount {
                account: GmailAccount {
                    user_id,
                    email: self
                        .cipher
                        .decrypt_string(&row.email_enc, &context(user_id, "email"))?,
                    connected_at: row.connected_at,
                    needs_reconnect: row.needs_reconnect,
                    wrong_account: false,
                },
                refresh_token: Secret(
                    self.cipher.decrypt_string(
                        &row.refresh_token_enc,
                        &context(user_id, "refresh_token"),
                    )?,
                ),
            })
        })
        .transpose()
    }

    async fn mark_needs_reconnect(&self, user_id: Uuid) -> Result<(), GmailRepoError> {
        sqlx::query(
            "UPDATE gmail_accounts SET needs_reconnect = true, updated_at = now()
             WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete(&self, user_id: Uuid) -> Result<Option<Secret>, GmailRepoError> {
        let token_enc: Option<Vec<u8>> = sqlx::query_scalar(
            "DELETE FROM gmail_accounts WHERE user_id = $1 RETURNING refresh_token_enc",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        // The row is gone either way; a token that won't decrypt just can't
        // be revoked from here (the user can still remove access at Google).
        Ok(token_enc.and_then(|enc| {
            self.cipher
                .decrypt_string(&enc, &context(user_id, "refresh_token"))
                .ok()
                .map(Secret)
        }))
    }
}

/// Against a real database: set `TEST_DATABASE_URL` (a throwaway database;
/// migrations run on it). Skipped otherwise.
#[cfg(test)]
mod tests {
    use gmail_core::{models::Secret, ports::GmailAccountRepo};
    use gyre_crypto::{Cipher, Keyring};
    use sqlx::PgPool;
    use uuid::Uuid;

    use super::PgGmailAccountRepo;

    async fn pool() -> Option<PgPool> {
        let url = std::env::var("TEST_DATABASE_URL").ok()?;
        let pool = gyre_db::connect(&url).await.expect("connect");
        gyre_db::migrate(&pool).await.expect("migrate");
        Some(pool)
    }

    async fn user(pool: &PgPool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, google_subject, email) VALUES ($1, $2, 'u@example.test')",
        )
        .bind(id)
        .bind(id.to_string())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    fn repo(pool: &PgPool) -> PgGmailAccountRepo {
        PgGmailAccountRepo::new(pool.clone(), Cipher::new(Keyring::new(1, &[7; 32])))
    }

    #[tokio::test]
    async fn stores_encrypted_reads_back_replaces_and_deletes() {
        let Some(pool) = pool().await else {
            eprintln!("TEST_DATABASE_URL not set: skipped");
            return;
        };
        let repo = repo(&pool);
        let ada = user(&pool).await;

        let account = repo
            .upsert(ada, "ada@gmail.test", &Secret("refresh-secret-1".into()))
            .await
            .unwrap();
        assert_eq!(account.email, "ada@gmail.test");

        // At rest: neither the address nor the token is readable.
        let (email_enc, token_enc): (Vec<u8>, Vec<u8>) = sqlx::query_as(
            "SELECT email_enc, refresh_token_enc FROM gmail_accounts WHERE user_id = $1",
        )
        .bind(ada)
        .fetch_one(&pool)
        .await
        .unwrap();
        for (raw, plain) in [(&email_enc, "ada@gmail"), (&token_enc, "refresh-secret")] {
            assert!(
                !raw.windows(plain.len()).any(|w| w == plain.as_bytes()),
                "{plain} at rest"
            );
        }

        let found = repo.find(ada).await.unwrap().unwrap();
        assert_eq!(found.account.email, "ada@gmail.test");
        assert_eq!(found.refresh_token, Secret("refresh-secret-1".into()));

        repo.upsert(ada, "ada@gmail.test", &Secret("refresh-secret-2".into()))
            .await
            .unwrap();
        assert_eq!(
            repo.find(ada).await.unwrap().unwrap().refresh_token,
            Secret("refresh-secret-2".into())
        );

        repo.mark_needs_reconnect(ada).await.unwrap();
        assert!(
            repo.find(ada)
                .await
                .unwrap()
                .unwrap()
                .account
                .needs_reconnect
        );
        // Connecting again clears it.
        repo.upsert(ada, "ada@gmail.test", &Secret("refresh-secret-2".into()))
            .await
            .unwrap();
        assert!(
            !repo
                .find(ada)
                .await
                .unwrap()
                .unwrap()
                .account
                .needs_reconnect
        );

        assert_eq!(
            repo.delete(ada).await.unwrap(),
            Some(Secret("refresh-secret-2".into()))
        );
        assert!(repo.find(ada).await.unwrap().is_none());
        assert_eq!(repo.delete(ada).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_value_moved_to_another_users_row_does_not_decrypt() {
        let Some(pool) = pool().await else {
            eprintln!("TEST_DATABASE_URL not set: skipped");
            return;
        };
        let repo = repo(&pool);
        let (ada, eve) = (user(&pool).await, user(&pool).await);
        repo.upsert(ada, "ada@gmail.test", &Secret("ada-token".into()))
            .await
            .unwrap();
        repo.upsert(eve, "eve@gmail.test", &Secret("eve-token".into()))
            .await
            .unwrap();

        // Copy Ada's encrypted token onto Eve's row.
        sqlx::query(
            "UPDATE gmail_accounts SET refresh_token_enc =
               (SELECT refresh_token_enc FROM gmail_accounts WHERE user_id = $1)
             WHERE user_id = $2",
        )
        .bind(ada)
        .bind(eve)
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            repo.find(eve).await.is_err(),
            "a moved value must not decrypt"
        );
    }

    #[tokio::test]
    async fn deleting_the_user_deletes_the_mailbox() {
        let Some(pool) = pool().await else {
            eprintln!("TEST_DATABASE_URL not set: skipped");
            return;
        };
        let repo = repo(&pool);
        let ada = user(&pool).await;
        repo.upsert(ada, "ada@gmail.test", &Secret("t".into()))
            .await
            .unwrap();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(ada)
            .execute(&pool)
            .await
            .unwrap();

        assert!(repo.find(ada).await.unwrap().is_none());
    }
}
