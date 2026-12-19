//! SQLite checkpoint store for durable task state.
//!
//! Checkpoints hold the full serialized `SwarmState`, including agent holder
//! keys for the local development representation. Production deployments
//! should protect the database file and move keys to a KMS or per-agent store.

use std::path::Path;
use std::sync::Mutex;

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::registry::CapabilityEntry;
use crate::runtime::{Checkpoint, Runtime, RuntimeError, TaskOutcome};

#[derive(Debug)]
pub struct CheckpointStore {
    conn: Mutex<Connection>,
}

impl CheckpointStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        let path = path.as_ref();
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir).map_err(|e| RuntimeError::Storage(e.to_string()))?;
        }
        let conn = Connection::open(path).map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS runtime_checkpoints (
                swarm_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, RuntimeError> {
        self.conn
            .lock()
            .map_err(|_| RuntimeError::Storage("checkpoint store lock poisoned".into()))
    }

    pub fn save(&self, checkpoint: &Checkpoint) -> Result<(), RuntimeError> {
        let state_json = serde_json::to_string(&checkpoint.state)?;
        let swarm_id = checkpoint.state.swarm_id.to_string();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO runtime_checkpoints (swarm_id, version, state_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(swarm_id) DO UPDATE SET
                version = excluded.version,
                state_json = excluded.state_json,
                updated_at = excluded.updated_at",
            params![
                swarm_id,
                checkpoint.version as i64,
                state_json,
                Utc::now().to_rfc3339()
            ],
        )
        .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load(&self, swarm_id: &str) -> Result<Option<Checkpoint>, RuntimeError> {
        let conn = self.lock()?;
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT version, state_json FROM runtime_checkpoints WHERE swarm_id = ?1",
                params![swarm_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        match row {
            Some((version, state_json)) => {
                let state = serde_json::from_str(&state_json)?;
                Ok(Some(Checkpoint {
                    version: version as u32,
                    state,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn list(&self) -> Result<Vec<String>, RuntimeError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT swarm_id FROM runtime_checkpoints ORDER BY updated_at, swarm_id")
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| RuntimeError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete(&self, swarm_id: &str) -> Result<bool, RuntimeError> {
        let conn = self.lock()?;
        let rows = conn
            .execute(
                "DELETE FROM runtime_checkpoints WHERE swarm_id = ?1",
                params![swarm_id],
            )
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(rows > 0)
    }
}

/// SQLite store for finished task outcomes served by the HTTP API.
#[derive(Debug)]
pub struct OutcomeStore {
    conn: Mutex<Connection>,
}

impl OutcomeStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        let path = path.as_ref();
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir).map_err(|e| RuntimeError::Storage(e.to_string()))?;
        }
        let conn = Connection::open(path).map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS runtime_outcomes (
                task_id TEXT PRIMARY KEY,
                outcome_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, RuntimeError> {
        self.conn
            .lock()
            .map_err(|_| RuntimeError::Storage("outcome store lock poisoned".into()))
    }

    pub fn save(&self, task_id: Uuid, outcome: &TaskOutcome) -> Result<(), RuntimeError> {
        let outcome_json = serde_json::to_string(outcome)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO runtime_outcomes (task_id, outcome_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET
                outcome_json = excluded.outcome_json,
                updated_at = excluded.updated_at",
            params![task_id.to_string(), outcome_json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load(&self, task_id: Uuid) -> Result<Option<TaskOutcome>, RuntimeError> {
        let conn = self.lock()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT outcome_json FROM runtime_outcomes WHERE task_id = ?1",
                params![task_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }
}

impl Runtime {
    /// Persist the current task state at a phase boundary.
    pub fn save_checkpoint(&self, store: &CheckpointStore) -> Result<(), RuntimeError> {
        store.save(&self.checkpoint()?)
    }

    /// Restore a runtime from a SQLite checkpoint.
    pub fn load_checkpoint(
        config: crate::RuntimeConfig,
        store: &CheckpointStore,
        swarm_id: &str,
    ) -> Result<Option<Self>, RuntimeError> {
        match store.load(swarm_id)? {
            Some(checkpoint) => Ok(Some(Self::from_checkpoint(config, checkpoint)?)),
            None => Ok(None),
        }
    }
}

/// SQLite store for imported external capability offers.
#[derive(Debug)]
pub struct ExternalRegistry {
    conn: Mutex<Connection>,
}

impl ExternalRegistry {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        let path = path.as_ref();
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir).map_err(|e| RuntimeError::Storage(e.to_string()))?;
        }
        let conn = Connection::open(path).map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS external_capabilities (
                id TEXT PRIMARY KEY,
                entry_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, RuntimeError> {
        self.conn
            .lock()
            .map_err(|_| RuntimeError::Storage("external registry lock poisoned".into()))
    }

    pub fn save(&self, entry: &CapabilityEntry) -> Result<(), RuntimeError> {
        let entry_json = serde_json::to_string(entry)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO external_capabilities (id, entry_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                entry_json = excluded.entry_json,
                updated_at = excluded.updated_at",
            params![entry.id, entry_json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<CapabilityEntry>, RuntimeError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT entry_json FROM external_capabilities ORDER BY id")
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| RuntimeError::Storage(e.to_string()))?;
            out.push(serde_json::from_str(&json)?);
        }
        Ok(out)
    }

    pub fn remove(&self, id: &str) -> Result<bool, RuntimeError> {
        let conn = self.lock()?;
        let rows = conn
            .execute(
                "DELETE FROM external_capabilities WHERE id = ?1",
                params![id],
            )
            .map_err(|e| RuntimeError::Storage(e.to_string()))?;
        Ok(rows > 0)
    }
}
