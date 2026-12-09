use std::path::Path;
use std::sync::Mutex;

use anyhow::Result;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};

use crate::protocol::LogItem;

/// 基于 SQLite WAL 的断网日志落盘缓冲（保证单机执行日志连续序号与断点续传）。
pub struct LogSpool {
    conn: Mutex<Connection>,
}

impl LogSpool {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS log_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                stream TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_log_entries_session_seq
                ON log_entries (session_id, sequence);
            "#,
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// 将单条日志持久化到本地 WAL 队列。
    pub fn append(
        &self,
        task_id: &str,
        execution_id: &str,
        session_id: &str,
        sequence: i64,
        stream: &str,
        content: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("log spool mutex poisoned");
        conn.execute(
            "INSERT INTO log_entries (task_id, execution_id, session_id, sequence, stream, content, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                task_id,
                execution_id,
                session_id,
                sequence,
                stream,
                content,
                timestamp.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// 读取指定 session 待上传的一批日志。
    pub fn read_batch(&self, session_id: &str, limit: usize) -> Result<Vec<LogItem>> {
        let conn = self.conn.lock().expect("log spool mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT sequence, stream, content, timestamp
             FROM log_entries
             WHERE session_id = ?1
             ORDER BY sequence ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session_id, limit as i64], |row| {
            let ts_str: String = row.get(3)?;
            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(LogItem {
                sequence: row.get(0)?,
                stream: row.get(1)?,
                content: row.get(2)?,
                timestamp,
            })
        })?;

        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    /// 平台确认 `ack_sequence` 后清理已落盘记录。
    pub fn ack_through(&self, session_id: &str, ack_sequence: i64) -> Result<()> {
        let conn = self.conn.lock().expect("log spool mutex poisoned");
        conn.execute(
            "DELETE FROM log_entries WHERE session_id = ?1 AND sequence <= ?2",
            params![session_id, ack_sequence],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spools_reads_and_acks_logs() {
        let temp = std::env::temp_dir().join(format!("pzagent-log-test-{}.sqlite3", uuid::Uuid::new_v4()));
        let spool = LogSpool::open(&temp).unwrap();
        spool
            .append("t1", "e1", "s1", 1, "stdout", "line1\n", Utc::now())
            .unwrap();
        spool
            .append("t1", "e1", "s1", 2, "stderr", "line2\n", Utc::now())
            .unwrap();

        let batch = spool.read_batch("s1", 10).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].sequence, 1);

        spool.ack_through("s1", 1).unwrap();
        let remaining = spool.read_batch("s1", 10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].sequence, 2);

        let _ = std::fs::remove_file(&temp);
    }
}
