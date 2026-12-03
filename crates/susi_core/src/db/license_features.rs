use super::*;

impl LicenseDb {
    /// The feature catalog offered when creating or editing a license, in
    /// insertion order. Returns (id, label, description).
    pub fn list_license_features(&self) -> Result<Vec<(String, String, String)>, LicenseError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, label, description FROM license_features ORDER BY rowid")
            .map_err(|e| LicenseError::Other(format!("DB prepare: {}", e)))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| LicenseError::Other(format!("DB query: {}", e)))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// Returns false when the id is already taken.
    pub fn insert_license_feature(&self, id: &str, label: &str, description: &str) -> Result<bool, LicenseError> {
        let rows = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO license_features (id, label, description) VALUES (?1, ?2, ?3)",
                params![id, label, description],
            )
            .map_err(|e| LicenseError::Other(format!("DB insert feature: {}", e)))?;
        Ok(rows > 0)
    }

    pub fn update_license_feature(&self, id: &str, label: &str, description: &str) -> Result<bool, LicenseError> {
        let rows = self
            .conn
            .execute(
                "UPDATE license_features SET label = ?2, description = ?3 WHERE id = ?1",
                params![id, label, description],
            )
            .map_err(|e| LicenseError::Other(format!("DB update feature: {}", e)))?;
        Ok(rows > 0)
    }

    /// Remove a feature from the catalog. Licenses that already carry it keep it.
    pub fn delete_license_feature(&self, id: &str) -> Result<bool, LicenseError> {
        let rows = self
            .conn
            .execute("DELETE FROM license_features WHERE id = ?1", params![id])
            .map_err(|e| LicenseError::Other(format!("DB delete feature: {}", e)))?;
        Ok(rows > 0)
    }
}
