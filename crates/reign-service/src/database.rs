// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Managed SQLite databases. The host chooses the file, the service owns its schema.
use crate::DatabaseInfo;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::Mutex;

/// The first entry upgrades schema 0 to 1, the second 1 to 2, and so on.
/// Only modify this database through the supplied transaction.
pub type Migration = fn(&Transaction<'_>) -> anyhow::Result<()>;

#[derive(Clone)]
pub struct ServiceDb(Arc<Mutex<Connection>>);

fn connect(path: &Path) -> Result<Connection> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "managed database is missing or not a regular file"
    );
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
    Ok(db)
}
fn open(info: DatabaseInfo, migrations: &[Migration]) -> Result<Connection> {
    let target = info.schema_version as usize;
    ensure!(
        target > 0 && target == migrations.len(),
        "migration list must match signed database.schema_version"
    );
    let mut db = connect(&info.path)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version = tx.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? as usize;
    ensure!(version <= target, "database downgrade refused");
    for (index, change) in migrations.iter().enumerate().skip(version) {
        change(&tx).with_context(|| format!("migration to schema {} failed", index + 1))?;
        ensure!(!tx.is_autocommit(), "migration closed its transaction");
        tx.pragma_update(None, "user_version", (index + 1) as i64)?;
    }
    if version != target {
        ensure!(
            !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
            "foreign key check failed"
        );
    }
    tx.commit()?;
    Ok(db)
}
impl ServiceDb {
    pub(crate) async fn migrate(info: DatabaseInfo, migrations: &[Migration]) -> Result<Self> {
        let migrations = migrations.to_vec();
        let conn = tokio::task::spawn_blocking(move || open(info, &migrations)).await??;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }
    /// Serialize work on a blocking worker. Never retain a connection across an await.
    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut guard = self.0.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || f(&mut guard)).await?
    }
    pub async fn transaction<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let v = f(&tx)?;
            tx.commit()?;
            Ok(v)
        })
        .await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn first(tx: &Transaction<'_>) -> Result<()> {
        tx.execute("CREATE TABLE things(n INTEGER)", [])?;
        Ok(())
    }
    fn bad(tx: &Transaction<'_>) -> Result<()> {
        tx.execute("INSERT INTO things VALUES (1)", [])?;
        anyhow::bail!("abort")
    }
    #[tokio::test]
    async fn schema_and_business_writes_are_atomic() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("app.sqlite3");
        drop(Connection::open(&path)?);
        let mut spec = DatabaseInfo {
            path: path.clone(),
            schema_version: 2,
        };
        assert!(open(spec.clone(), &[first, bad]).is_err());
        let db = connect(&path)?;
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
            0
        );
        assert!(!db.table_exists(None, "things")?);
        spec.schema_version = 1;
        let conn = ServiceDb::migrate(spec.clone(), &[first]).await?;
        conn.transaction(|tx| {
            tx.execute("INSERT INTO things VALUES (4)", [])?;
            Ok(())
        })
        .await?;
        assert!(conn.transaction(bad).await.is_err());
        assert_eq!(
            conn.run(|c| Ok(c.query_row("SELECT sum(n) FROM things", [], |r| r.get::<_, i64>(0))?))
                .await?,
            4
        );
        assert!(open(spec.clone(), &[]).is_err());
        db.pragma_update(None, "user_version", 2)?;
        assert!(open(spec, &[first]).is_err());
        Ok(())
    }
}
