use super::*;

pub const PRODUCTION_RESULTS: [&str; 3] = ["PASS", "FAIL", "REFUSED"];

/// One production step as uploaded by a station.
pub struct NewProductionEvent {
    pub record_id: String,
    pub uid: String,
    pub serial: String,
    pub model: String,
    pub step: String,
    pub result: String,
    pub station: String,
    pub operator: String,
    pub firmware_sha256: String,
    pub occurred_at: DateTime<Utc>,
    pub record: serde_json::Value,
}

/// Fixed-width UTC form, so timestamps order as strings.
fn stamp(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

const UNIT_COLUMNS: &str = "uid, serial, model, last_step, last_result, last_event_at, created_at";

fn row_to_unit(r: &rusqlite::Row) -> rusqlite::Result<ProductionUnitRow> {
    Ok(ProductionUnitRow {
        uid: r.get(0)?,
        serial: r.get(1)?,
        model: r.get(2)?,
        last_step: r.get(3)?,
        last_result: r.get(4)?,
        last_event_at: r.get(5)?,
        created_at: r.get(6)?,
    })
}

impl LicenseDb {
    /// Store a batch atomically. Returns one flag per event: true when it was
    /// stored, false when its record_id was already known.
    pub fn insert_production_events(
        &self,
        events: &[NewProductionEvent],
        uploaded_by: &str,
    ) -> Result<Vec<bool>, LicenseError> {
        let err = |e: rusqlite::Error| LicenseError::Other(format!("DB insert production event: {}", e));
        let now = stamp(&Utc::now());
        let tx = self.conn.unchecked_transaction().map_err(err)?;
        let mut stored = Vec::with_capacity(events.len());
        for ev in events {
            let at = stamp(&ev.occurred_at);
            let n = tx
                .execute(
                    "INSERT OR IGNORE INTO production_events
                     (record_id, uid, step, result, station, operator, firmware_sha256,
                      occurred_at, received_at, uploaded_by, record)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        ev.record_id, ev.uid, ev.step, ev.result, ev.station, ev.operator,
                        ev.firmware_sha256, at, now, uploaded_by, ev.record.to_string()
                    ],
                )
                .map_err(err)?;
            stored.push(n > 0);
            if n == 0 || ev.uid.is_empty() {
                continue;
            }
            // The offline queue may deliver out of order: only a newer event
            // moves the unit's latest state.
            tx.execute(
                "INSERT INTO production_units
                 (uid, serial, model, last_step, last_result, last_event_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(uid) DO UPDATE SET
                   serial = CASE WHEN excluded.serial != '' AND (serial = '' OR excluded.last_event_at >= last_event_at)
                                 THEN excluded.serial ELSE serial END,
                   model = CASE WHEN excluded.model != '' AND (model = '' OR excluded.last_event_at >= last_event_at)
                                THEN excluded.model ELSE model END,
                   last_step = CASE WHEN excluded.last_event_at >= last_event_at THEN excluded.last_step ELSE last_step END,
                   last_result = CASE WHEN excluded.last_event_at >= last_event_at THEN excluded.last_result ELSE last_result END,
                   last_event_at = MAX(last_event_at, excluded.last_event_at)",
                params![ev.uid, ev.serial, ev.model, ev.step, ev.result, at, now],
            )
            .map_err(err)?;
        }
        tx.commit().map_err(err)?;
        Ok(stored)
    }

    /// Units with the most recent activity first. `query` matches any part of
    /// the serial number or chip UID.
    pub fn list_production_units(
        &self,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ProductionUnitRow>, LicenseError> {
        let pattern = query.map(|q| {
            format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
        });
        let sql = format!(
            "SELECT {UNIT_COLUMNS} FROM production_units
             WHERE (?1 IS NULL OR serial LIKE ?1 ESCAPE '\\' OR uid LIKE ?1 ESCAPE '\\')
             ORDER BY last_event_at DESC, uid LIMIT ?2"
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| LicenseError::Other(format!("DB prepare list_production_units: {}", e)))?;
        let rows = stmt
            .query_map(params![pattern, limit], row_to_unit)
            .map_err(|e| LicenseError::Other(format!("DB query list_production_units: {}", e)))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn get_production_unit(&self, uid: &str) -> Result<Option<ProductionUnitRow>, LicenseError> {
        self.conn
            .query_row(
                &format!("SELECT {UNIT_COLUMNS} FROM production_units WHERE uid = ?1"),
                params![uid],
                row_to_unit,
            )
            .optional()
            .map_err(|e| LicenseError::Other(format!("DB lookup production unit: {}", e)))
    }

    /// Remove a unit and its whole history. Returns false when it is unknown.
    pub fn delete_production_unit(&self, uid: &str) -> Result<bool, LicenseError> {
        let err = |e: rusqlite::Error| LicenseError::Other(format!("DB delete production unit: {}", e));
        let tx = self.conn.unchecked_transaction().map_err(err)?;
        tx.execute("DELETE FROM production_events WHERE uid = ?1", params![uid]).map_err(err)?;
        let n = tx.execute("DELETE FROM production_units WHERE uid = ?1", params![uid]).map_err(err)?;
        tx.commit().map_err(err)?;
        Ok(n > 0)
    }

    /// The full history of one unit, oldest first.
    pub fn list_production_events(&self, uid: &str) -> Result<Vec<ProductionEventRow>, LicenseError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, record_id, uid, step, result, station, operator, firmware_sha256,
                        occurred_at, received_at, uploaded_by, record
                 FROM production_events WHERE uid = ?1 ORDER BY occurred_at, id",
            )
            .map_err(|e| LicenseError::Other(format!("DB prepare list_production_events: {}", e)))?;
        let rows = stmt
            .query_map(params![uid], |r| {
                Ok(ProductionEventRow {
                    id: r.get(0)?,
                    record_id: r.get(1)?,
                    uid: r.get(2)?,
                    step: r.get(3)?,
                    result: r.get(4)?,
                    station: r.get(5)?,
                    operator: r.get(6)?,
                    firmware_sha256: r.get(7)?,
                    occurred_at: r.get(8)?,
                    received_at: r.get(9)?,
                    uploaded_by: r.get(10)?,
                    record: serde_json::from_str(&r.get::<_, String>(11)?).unwrap_or_default(),
                })
            })
            .map_err(|e| LicenseError::Other(format!("DB query list_production_events: {}", e)))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// Result counts per local day and step over the last `days` days, newest
    /// day first. `tz_offset_minutes` shifts UTC to the viewer's day boundary.
    pub fn production_daily_counts(
        &self,
        days: i64,
        tz_offset_minutes: i64,
    ) -> Result<Vec<ProductionDayRow>, LicenseError> {
        let shift = format!("{:+} minutes", tz_offset_minutes);
        let cutoff = stamp(&(Utc::now() - Duration::days(days)));
        let mut stmt = self
            .conn
            .prepare(
                "SELECT date(occurred_at, ?1) AS day, step,
                        SUM(result = 'PASS'), SUM(result = 'FAIL'), SUM(result = 'REFUSED')
                 FROM production_events WHERE occurred_at >= ?2
                 GROUP BY day, step ORDER BY day DESC, step",
            )
            .map_err(|e| LicenseError::Other(format!("DB prepare production_daily_counts: {}", e)))?;
        let rows = stmt
            .query_map(params![shift, cutoff], |r| {
                Ok(ProductionDayRow {
                    day: r.get(0)?,
                    step: r.get(1)?,
                    pass: r.get(2)?,
                    fail: r.get(3)?,
                    refused: r.get(4)?,
                })
            })
            .map_err(|e| LicenseError::Other(format!("DB query production_daily_counts: {}", e)))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(record_id: &str, uid: &str, step: &str, result: &str, at: &str) -> NewProductionEvent {
        NewProductionEvent {
            record_id: record_id.into(),
            uid: uid.into(),
            serial: if uid.is_empty() { String::new() } else { format!("SN-{uid}") },
            model: "LPMS-IG1".into(),
            step: step.into(),
            result: result.into(),
            station: "bench-1".into(),
            operator: "op".into(),
            firmware_sha256: "ab".repeat(32),
            occurred_at: DateTime::parse_from_rfc3339(at).unwrap().with_timezone(&Utc),
            record: serde_json::json!({ "durationS": 4.2 }),
        }
    }

    #[test]
    fn test_production_events_are_idempotent_and_order_independent() {
        let db = LicenseDb::open(":memory:").unwrap();
        let day = (Utc::now() - Duration::hours(2)).format("%Y-%m-%d").to_string();
        let at = |time: &str| format!("{day}T{time}Z");

        // The calibration arrives before the earlier programming step.
        let stored = db
            .insert_production_events(
                &[
                    event("r2", "U1", "calibrate", "PASS", &at("00:20:00")),
                    event("r1", "U1", "program", "FAIL", &at("00:10:00")),
                    event("r3", "", "program", "REFUSED", &at("00:15:00")),
                ],
                "station",
            )
            .unwrap();
        assert_eq!(stored, vec![true, true, true]);
        assert_eq!(
            db.insert_production_events(&[event("r1", "U1", "program", "PASS", &at("00:30:00"))], "station").unwrap(),
            vec![false],
            "a known record_id is a no-op"
        );

        let unit = db.get_production_unit("U1").unwrap().unwrap();
        assert_eq!((unit.last_step.as_str(), unit.last_result.as_str()), ("calibrate", "PASS"));
        assert_eq!(unit.serial, "SN-U1");
        assert!(db.get_production_unit("").unwrap().is_none(), "no unit row without a UID");

        let history = db.list_production_events("U1").unwrap();
        assert_eq!(history.iter().map(|e| e.record_id.as_str()).collect::<Vec<_>>(), ["r1", "r2"]);
        assert_eq!(history[0].record["durationS"], serde_json::json!(4.2));
        assert_eq!(history[0].uploaded_by, "station");

        assert_eq!(db.list_production_units(Some("n-u"), 10).unwrap().len(), 1, "search ignores case");
        assert_eq!(db.list_production_units(Some("%"), 10).unwrap().len(), 0, "wildcards are literal");
        assert_eq!(db.list_production_units(None, 10).unwrap().len(), 1);

        let daily = db.production_daily_counts(30, 0).unwrap();
        let counts: Vec<_> = daily.iter().map(|d| (d.day.as_str(), d.step.as_str(), d.pass, d.fail, d.refused)).collect();
        assert_eq!(counts, [(day.as_str(), "calibrate", 1, 0, 0), (day.as_str(), "program", 0, 1, 1)]);
        // 00:10-00:20 UTC is still the previous day ten hours to the west.
        assert!(db.production_daily_counts(30, -600).unwrap().iter().all(|d| d.day.as_str() < day.as_str()));

        assert!(db.delete_production_unit("U1").unwrap());
        assert!(!db.delete_production_unit("U1").unwrap(), "an unknown unit is reported");
        assert!(db.get_production_unit("U1").unwrap().is_none());
        assert!(db.list_production_events("U1").unwrap().is_empty());
        let daily = db.production_daily_counts(30, 0).unwrap();
        assert_eq!(daily.len(), 1, "events without a UID stay");
        assert_eq!((daily[0].step.as_str(), daily[0].refused), ("program", 1));
    }
}
