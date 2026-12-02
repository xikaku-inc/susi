use super::*;

impl LicenseDb {
    // -----------------------------------------------------------------------
    // OAuth clients and tokens (MCP relay)
    // -----------------------------------------------------------------------

    pub fn insert_oauth_client(
        &self,
        client_id: &str,
        name: &str,
        redirect_uris_json: &str,
    ) -> Result<(), LicenseError> {
        self.conn
            .execute(
                "INSERT INTO oauth_clients (client_id, name, redirect_uris, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![client_id, name, redirect_uris_json, Utc::now().to_rfc3339()],
            )
            .map_err(|e| LicenseError::Other(format!("DB insert: {}", e)))?;
        Ok(())
    }

    /// Returns (name, redirect_uris as a JSON array).
    pub fn get_oauth_client(
        &self,
        client_id: &str,
    ) -> Result<Option<(String, String)>, LicenseError> {
        self.conn
            .query_row(
                "SELECT name, redirect_uris FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| LicenseError::Other(format!("DB query: {}", e)))
    }

    /// Store a token pair bound to the user's current token_version, so a
    /// password change or reset revokes it along with the sessions.
    pub fn insert_oauth_token(
        &self,
        client_id: &str,
        username: &str,
        access_hash: &str,
        refresh_hash: &str,
        access_ttl_secs: i64,
        refresh_ttl_days: i64,
    ) -> Result<(), LicenseError> {
        let now = Utc::now();
        let n = self
            .conn
            .execute(
                "INSERT INTO oauth_tokens (client_id, username, token_version, access_hash,
                        refresh_hash, access_expires_at, refresh_expires_at, created_at)
                 SELECT ?1, username, token_version, ?3, ?4, ?5, ?6, ?7
                 FROM users WHERE username = ?2",
                params![
                    client_id,
                    username,
                    access_hash,
                    refresh_hash,
                    (now + Duration::seconds(access_ttl_secs)).to_rfc3339(),
                    (now + Duration::days(refresh_ttl_days)).to_rfc3339(),
                    now.to_rfc3339(),
                ],
            )
            .map_err(|e| LicenseError::Other(format!("DB insert: {}", e)))?;
        if n == 0 {
            return Err(LicenseError::Other("User not found".into()));
        }
        Ok(())
    }

    /// Username behind a live access token. Auth-hot path.
    pub fn oauth_access_user(&self, access_hash: &str) -> Result<Option<String>, LicenseError> {
        self.conn
            .query_row(
                "SELECT t.username FROM oauth_tokens t
                 JOIN users u ON u.username = t.username AND u.token_version = t.token_version
                 WHERE t.access_hash = ?1 AND t.access_expires_at > ?2",
                params![access_hash, Utc::now().to_rfc3339()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| LicenseError::Other(format!("DB query: {}", e)))
    }

    /// Exchange a live refresh token for a new pair in place. Returns false
    /// when the token is unknown, expired, revoked or owned by another client.
    pub fn rotate_oauth_token(
        &self,
        client_id: &str,
        refresh_hash: &str,
        new_access_hash: &str,
        new_refresh_hash: &str,
        access_ttl_secs: i64,
        refresh_ttl_days: i64,
    ) -> Result<bool, LicenseError> {
        let now = Utc::now();
        let n = self
            .conn
            .execute(
                "UPDATE oauth_tokens SET access_hash = ?3, refresh_hash = ?4,
                        access_expires_at = ?5, refresh_expires_at = ?6
                 WHERE refresh_hash = ?2 AND client_id = ?1 AND refresh_expires_at > ?7
                   AND token_version =
                       (SELECT token_version FROM users WHERE username = oauth_tokens.username)",
                params![
                    client_id,
                    refresh_hash,
                    new_access_hash,
                    new_refresh_hash,
                    (now + Duration::seconds(access_ttl_secs)).to_rfc3339(),
                    (now + Duration::days(refresh_ttl_days)).to_rfc3339(),
                    now.to_rfc3339(),
                ],
            )
            .map_err(|e| LicenseError::Other(format!("DB update: {}", e)))?;
        Ok(n > 0)
    }

    /// Delete expired grants, and clients that never obtained one.
    pub fn purge_expired_oauth(&self) -> Result<usize, LicenseError> {
        let now = Utc::now();
        let tokens = self
            .conn
            .execute(
                "DELETE FROM oauth_tokens WHERE refresh_expires_at < ?1",
                params![now.to_rfc3339()],
            )
            .map_err(|e| LicenseError::Other(format!("DB delete: {}", e)))?;
        let clients = self
            .conn
            .execute(
                "DELETE FROM oauth_clients WHERE created_at < ?1
                 AND client_id NOT IN (SELECT client_id FROM oauth_tokens)",
                params![(now - Duration::days(1)).to_rfc3339()],
            )
            .map_err(|e| LicenseError::Other(format!("DB delete: {}", e)))?;
        Ok(tokens + clients)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_with_user() -> LicenseDb {
        let db = LicenseDb::open(":memory:").unwrap();
        db.create_user("alice", "hash", "user").unwrap();
        db
    }

    #[test]
    fn token_lifecycle() {
        let db = db_with_user();
        db.insert_oauth_client("c1", "Claude", "[\"https://claude.ai/cb\"]").unwrap();
        assert_eq!(db.get_oauth_client("c1").unwrap().unwrap().0, "Claude");
        assert!(db.get_oauth_client("nope").unwrap().is_none());

        db.insert_oauth_token("c1", "alice", "a1", "r1", 3600, 90).unwrap();
        assert_eq!(db.oauth_access_user("a1").unwrap().as_deref(), Some("alice"));
        assert!(db.oauth_access_user("r1").unwrap().is_none());

        assert!(!db.rotate_oauth_token("other", "r1", "a2", "r2", 3600, 90).unwrap());
        assert!(db.rotate_oauth_token("c1", "r1", "a2", "r2", 3600, 90).unwrap());
        assert!(db.oauth_access_user("a1").unwrap().is_none());
        assert_eq!(db.oauth_access_user("a2").unwrap().as_deref(), Some("alice"));
        assert!(!db.rotate_oauth_token("c1", "r1", "a3", "r3", 3600, 90).unwrap());
    }

    #[test]
    fn expiry_and_password_reset_revoke() {
        let db = db_with_user();
        db.insert_oauth_token("c1", "alice", "a1", "r1", -1, 90).unwrap();
        assert!(db.oauth_access_user("a1").unwrap().is_none());
        assert!(db.rotate_oauth_token("c1", "r1", "a2", "r2", 3600, 90).unwrap());

        db.reset_user_password("alice", "newhash").unwrap();
        assert!(db.oauth_access_user("a2").unwrap().is_none());
        assert!(!db.rotate_oauth_token("c1", "r2", "a3", "r3", 3600, 90).unwrap());

        assert!(db.insert_oauth_token("c1", "ghost", "a9", "r9", 3600, 90).is_err());
    }

    #[test]
    fn purge_drops_expired_grants_and_idle_clients() {
        let db = db_with_user();
        db.insert_oauth_client("used", "A", "[]").unwrap();
        db.insert_oauth_client("idle", "B", "[]").unwrap();
        db.conn
            .execute("UPDATE oauth_clients SET created_at = '2000-01-01T00:00:00+00:00'", [])
            .unwrap();
        db.insert_oauth_token("used", "alice", "a1", "r1", 3600, 90).unwrap();
        db.insert_oauth_token("used", "alice", "a2", "r2", 3600, -1).unwrap();
        assert_eq!(db.purge_expired_oauth().unwrap(), 2);
        assert!(db.get_oauth_client("used").unwrap().is_some());
        assert!(db.get_oauth_client("idle").unwrap().is_none());
        assert!(db.oauth_access_user("a1").unwrap().is_some());
    }
}
