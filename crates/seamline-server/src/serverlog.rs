//! 0.5.8 (Cleis mockup 97): the server's log, read by admins in Settings › Logs: starts,
//! updates, backups and copies, sign-ins and joins refused, rows refused with their reason,
//! members removed, admin commands. Kept 30 days in the server file; never a secret, never a
//! record's content.

use crate::api::Caller;
use crate::{ApiErr, App};
use axum::Json;
use axum::extract::State;
use rusqlite::{Connection, params};
use seamline_proto::org::{ServerLogLine, ServerLogs};
use std::sync::Arc;

type Res<T> = Result<Json<T>, ApiErr>;

/// How long a line is kept.
const KEEP_SECS: i64 = 30 * 86_400;

/// The most lines given at once.
const MAX_LINES: i64 = 5000;

pub(crate) fn ensure(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS server_log (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, level TEXT NOT NULL, source TEXT NOT NULL, message TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', member TEXT NOT NULL DEFAULT '') STRICT;
         CREATE INDEX IF NOT EXISTS server_log_at ON server_log(at);",
    )
}

/// A line written; older lines than 30 days go. Never fails the caller.
pub(crate) fn note(
    conn: &Connection,
    level: &str,
    source: &str,
    message: &str,
    detail: &str,
    member: &str,
) {
    let t = seamline_proto::now();
    let _ = conn.execute(
        "INSERT INTO server_log(at, level, source, message, detail, member) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![t, level, source, message, detail, member],
    );
    let _ = conn.execute("DELETE FROM server_log WHERE at < ?1", [t - KEEP_SECS]);
}

/// The lines, newest first.
pub(crate) fn lines(conn: &Connection) -> rusqlite::Result<Vec<ServerLogLine>> {
    conn.prepare(
        "SELECT at, level, source, message, detail, member FROM server_log ORDER BY at DESC, id DESC LIMIT ?1",
    )?
    .query_map([MAX_LINES], |r| {
        Ok(ServerLogLine {
            at: r.get(0)?,
            level: r.get(1)?,
            source: r.get(2)?,
            message: r.get(3)?,
            detail: r.get(4)?,
            member: r.get(5)?,
        })
    })?
    .collect()
}

impl App {
    /// A line of the server's log (outside a request).
    pub fn note(&self, level: &str, source: &str, message: &str, detail: &str) {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        note(&conn, level, source, message, detail, "");
    }
}

/// `GET /v1/logs`: admins only.
pub(crate) async fn list(State(app): State<Arc<App>>, caller: Caller) -> Res<ServerLogs> {
    if !caller.role.is_admin() {
        return Err(ApiErr::forbidden("Admins only."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    Ok(Json(ServerLogs {
        lines: lines(&conn)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_newest_first() {
        let conn = Connection::open_in_memory().unwrap();
        ensure(&conn).unwrap();
        note(&conn, "info", "Server", "Started · 0.5.8", "", "");
        note(
            &conn,
            "error",
            "Push",
            "1 row refused",
            "clabel/1: old key",
            "Lea",
        );
        let l = lines(&conn).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].source, "Push");
        assert_eq!(l[0].member, "Lea");
    }
}
