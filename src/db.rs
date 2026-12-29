use crate::error::Result;
use anyhow::{Context, ensure};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::{path::Path, sync::Arc, time::Duration};

use tokio::sync::Mutex;

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.recursive(true).create(parent)?;
        }
        let mut db =
            Connection::open(path).with_context(|| format!("无法打开 {}", path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;",
        )?;
        Self::migrate(&mut db)?;
        Ok(Self(Arc::new(Mutex::new(db))))
    }

    pub fn migrate(db: &mut Connection) -> anyhow::Result<()> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(version <= 3, "数据库版本过新，拒绝降级");
        if version == 0 {
            tx.execute_batch(include_str!("schema.sql"))?;
        }
        if version < 2 {
            tx.execute_batch(include_str!("services.sql"))?;
        }
        if version < 3 {
            tx.execute_batch(include_str!("resources.sql"))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// WAL readers are independent from the writer queue. A keyword search
    /// cannot hold the mutex used for authentication, audits or ingestion.
    pub fn reader(path: &Path) -> anyhow::Result<Self> {
        use rusqlite::OpenFlags;
        let db = Connection::open_with_flags(
            path.canonicalize()?,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(3))?;
        db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA query_only=ON;")?;
        Ok(Self(Arc::new(Mutex::new(db))))
    }
    pub(crate) fn journal(path: &Path) -> anyhow::Result<Self> {
        use rusqlite::OpenFlags;
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(3))?;
        db.execute_batch(include_str!("journal.sql"))?;
        Ok(Self(Arc::new(Mutex::new(db))))
    }

    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // Queue waiters asynchronously; only the connection holder needs a worker thread.
        let mut conn = self.0.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || f(&mut conn)).await?
    }

    pub async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let result = f(&tx)?;
            tx.commit()?;
            Ok(result)
        })
        .await
    }

    pub async fn cleanup(&self) -> Result<()> {
        self.write(|tx| {
            for table in ["sessions", "pending", "codes", "devices", "grants"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE expires<=unixepoch()"),
                    [],
                )?;
            }
            Ok(())
        })
        .await
    }
}
