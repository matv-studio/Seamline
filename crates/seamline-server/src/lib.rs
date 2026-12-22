//! Seamline organization server (D-26, D-32, D-59): one binary, one SQLite file, HTTPS with a
//! self-signed certificate that the apps pin.
//!
//! It never sees a key that opens a record. It checks who may read and write each space, keeps
//! the previous versions of each item, writes the activity log (signed and chained), and hands
//! each member the space keys others wrapped for them.

#![forbid(unsafe_code)]

pub mod addresses;
pub mod api;
pub mod config;
pub mod db;
pub mod delivery;
pub mod local;
pub mod oidc;
pub mod relocate;
pub mod selfupdate;
pub mod serverlog;
pub mod stack;
pub mod storage;
pub mod tls;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
use seamline_proto::org::{ApiError, Invitation};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::TcpListener;
use tower::ServiceExt;

pub const DB_FILE: &str = "server.db";
/// S-08: the organizations a server hosts besides its own, one data folder each under
/// `<data>/orgs/<name>`, served under `/o/<name>` with the server's certificate.
pub const ORGS_DIR: &str = "orgs";

/// An hosted organization's name (S-08), as `seamline_proto::org::hosted_name_ok` says.
pub fn org_name_ok(name: &str) -> bool {
    seamline_proto::org::hosted_name_ok(name)
}

/// The path an hosted organization is served under (S-08).
pub fn org_prefix(name: &str) -> String {
    format!("/o/{name}")
}
/// This server's version: the apps built with it install and offer this one (S-03).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The repository whose releases hold the server archives (`Seamline-Server-<v>-<sha>.zip`).
pub const RELEASES: &str = "https://github.com/matv-studio/Seamline/releases";
/// Invitations expire after a week.
pub const INVITE_DAYS: i64 = 7;
/// Sessions last a working day.
/// Connections served at once (audit S-4).
pub const MAX_CONNECTIONS: usize = 512;

pub const SESSION_SECS: i64 = 12 * 3600;
/// An announced certificate replaces the current one at the first restart after this delay.
pub const ROTATION_DAYS: i64 = 7;

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("{0}")]
    Setup(String),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Shared state of a running server.
pub struct App {
    pub db: Mutex<Connection>,
    pub log: Mutex<db::Log>,
    pub cert: [u8; 32],
    pub dir: PathBuf,
    failures: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    /// `seamline-server.toml`, read at start; its sending sections (`[sms]`, `[[oidc]]`)
    /// can be changed from the app while it runs (mockup 57, D-187): read it by `config()`.
    pub settings: std::sync::RwLock<config::Config>,
    /// Identity providers' keys (D-64).
    pub keys: oidc::KeyCache,
    /// Codes kept instead of sent (`capture_codes`, tests).
    pub outbox: Mutex<Option<Vec<delivery::Sent>>>,
    /// 0.5.4: where the backups go and how each copy last went.
    pub storage: Mutex<storage::State>,
    /// D-181: the organization moved there (`host:port`); this place only says so.
    pub moved: Mutex<Option<String>>,
    /// D-192: raised by every write that went through (`api::changes`); `/v1/wait` answers as
    /// soon as it passes what the app last saw.
    pub changes: tokio::sync::watch::Sender<u64>,
    /// S-08: the path this organization is served under (`/o/<name>`), empty for the server's
    /// own; added to the addresses given to the apps.
    pub prefix: String,
    /// 0.5.5 (Cleis D-300): the data folder being moved there; writes wait meanwhile.
    pub relocating: Mutex<Option<String>>,
}

/// Address of the peer, set on each request.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub SocketAddr);

/// A refused request: status, stable code, message, and the PIN's length with the `pin_*` codes
/// (the app shows that many boxes, D-79).
#[derive(Debug)]
pub struct ApiErr(pub StatusCode, pub &'static str, pub String, pub Option<u8>);

impl ApiErr {
    pub fn forbidden(msg: &str) -> Self {
        Self(StatusCode::FORBIDDEN, "forbidden", msg.into(), None)
    }
    pub fn bad(msg: &str) -> Self {
        Self(StatusCode::BAD_REQUEST, "bad_request", msg.into(), None)
    }
    /// 0.5.10 (S-18): another space holds this use.
    pub fn only_one() -> Self {
        Self(
            StatusCode::CONFLICT,
            "only_one",
            "The organization already has this space.".into(),
            None,
        )
    }
    pub fn not_found(msg: &str) -> Self {
        Self(StatusCode::NOT_FOUND, "not_found", msg.into(), None)
    }
    pub fn unauthorized(code: &'static str, msg: &str) -> Self {
        Self(StatusCode::UNAUTHORIZED, code, msg.into(), None)
    }
    /// A `pin_*` refusal (D-79, D-98): the PIN's length, or 0 when a password is asked.
    pub fn pin(code: &'static str, msg: &str, length: u8) -> Self {
        Self(StatusCode::UNAUTHORIZED, code, msg.into(), Some(length))
    }

    /// A `pin_*` refusal for the organization's rule: its PIN's length, or a password.
    pub fn access(code: &'static str, msg: &str, rule: &seamline_proto::org::AccessRule) -> Self {
        let len = match rule.with {
            seamline_proto::org::AccessWith::Pin => rule.length,
            _ => 0,
        };
        Self::pin(code, msg, len)
    }
}

/// The digest of an organization's password or PIN (D-79, D-98): the authentication half of
/// Argon2id, in hex. Made by the admin's app, checked by the server or, in a shared folder, by
/// each member's app.
pub fn access_digest(
    secret: &str,
    salt: &[u8; 16],
    params: seamline_crypto::KdfParams,
) -> Result<String, String> {
    let k = seamline_crypto::derive_master_key(secret, salt, params).map_err(|e| e.to_string())?;
    Ok(data_encoding::HEXLOWER.encode(k.authentication.as_bytes()))
}

/// A new digest of `secret`, with a random salt and Cleis' default cost.
pub fn new_access_secret(secret: &str) -> Result<seamline_proto::org::AccessSecret, String> {
    let salt: [u8; 16] = seamline_crypto::random_bytes().map_err(|e| e.to_string())?;
    let params = seamline_crypto::KdfParams::default();
    Ok(seamline_proto::org::AccessSecret {
        salt: data_encoding::HEXLOWER.encode(&salt),
        hash: access_digest(secret, &salt, params)?,
        params,
    })
}

/// Whether `secret` is the one `stored` was made from.
pub fn access_matches(stored: &seamline_proto::org::AccessSecret, secret: &str) -> bool {
    let Some(salt) = data_encoding::HEXLOWER
        .decode(stored.salt.as_bytes())
        .ok()
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
    else {
        return false;
    };
    access_digest(secret, &salt, stored.params).is_ok_and(|h| {
        use subtle_eq::ct_eq;
        ct_eq(h.as_bytes(), stored.hash.as_bytes())
    })
}

/// Comparison that does not stop at the first different byte.
mod subtle_eq {
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl From<rusqlite::Error> for ApiErr {
    fn from(e: rusqlite::Error) -> Self {
        eprintln!("database error: {e}");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server",
            "The server could not save this change.".into(),
            None,
        )
    }
}

/// D-181: where the organization went (`meta`), set by `/v1/move-out`.
pub const MOVED_TO: &str = "moved_to";
/// The organization's Stack as files, in the data folder (Readable folders, Cleis D-300).
pub const STACK_DIR: &str = "Stack";
/// Since when this place holds the organization (seconds since 1970).
pub const HERE_SINCE: &str = "here_since";

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (
            self.0,
            axum::Json(ApiError {
                error: self.1.into(),
                message: self.2,
                pin_length: self.3.filter(|l| *l > 0),
                password: self.3 == Some(0),
            }),
        )
            .into_response()
    }
}

impl App {
    /// Copies the server file into `dir` (`server-YYYYMMDD-HHMMSS.db`) and keeps the `keep` most
    /// recent copies (D-63).
    pub fn backup_to(&self, dir: &Path, keep: u32) -> Result<PathBuf, ServerError> {
        std::fs::create_dir_all(dir)?;
        restrict(dir);
        let now = seamline_proto::now();
        let (y, mo, d) = civil(now.div_euclid(86_400));
        let s = now.rem_euclid(86_400);
        let name = format!(
            "server-{y}{mo:02}{d:02}-{:02}{:02}{:02}.db",
            s / 3600,
            s % 3600 / 60,
            s % 60
        );
        let dest = dir.join(name);
        let tmp = dir.join(".backup.tmp");
        let _ = std::fs::remove_file(&tmp);
        self.copy_into(&tmp)?;
        std::fs::rename(&tmp, &dest)?;
        let mut old: Vec<PathBuf> = std::fs::read_dir(dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("server-") && n.ends_with(".db"))
            })
            .collect();
        old.sort();
        let keep = keep.max(1) as usize;
        if old.len() > keep {
            for p in &old[..old.len() - keep] {
                let _ = std::fs::remove_file(p);
            }
        }
        Ok(dest)
    }

    /// S-19: a whole copy of the server file, read by a connection of its own: the requests go on
    /// meanwhile (a large Stack on a NAS held every app for the time of the copy).
    pub(crate) fn copy_into(&self, to: &Path) -> Result<(), rusqlite::Error> {
        let conn = Connection::open(self.dir.join(DB_FILE))?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.execute("VACUUM INTO ?1", [to.to_string_lossy().as_ref()])?;
        Ok(())
    }

    /// Creates the data folder's database and certificate. Returns the invitation code of the
    /// first administrator.
    pub fn init(dir: &Path, org: &str, names: &[String]) -> Result<String, ServerError> {
        let id = tls::Identity::generate(names).map_err(ServerError::Setup)?;
        Self::init_with(dir, org, id)
    }

    /// S-08: one more organization hosted by the server whose data folder is `main`, under
    /// `<main>/orgs/<name>`, with the server's certificate (its invitation codes pin it).
    /// Returns the invitation code of its first administrator.
    pub fn add_org(main: &Path, name: &str, org: &str) -> Result<String, ServerError> {
        if !org_name_ok(name) {
            return Err(ServerError::Setup(
                "the name: 1 to 32 lower-case letters, digits or -".into(),
            ));
        }
        let host = Self::open(main)?;
        let id = host.identity()?;
        let dir = main.join(ORGS_DIR).join(name);
        let code = Self::init_with(&dir, org, id)?;
        // Its addresses start as the server's (an admin of the organization changes its own).
        if let Ok(text) = std::fs::read(config::Config::path(main)) {
            std::fs::write(config::Config::path(&dir), text)?;
        }
        Ok(code)
    }

    /// S-08: the organizations hosted besides the server's own, by name, each opened with the
    /// server's current certificate (copied in, so a rotation reaches them).
    pub fn open_hosted(&self) -> Result<Vec<(String, Arc<App>)>, ServerError> {
        let root = self.dir.join(ORGS_DIR);
        let Ok(entries) = std::fs::read_dir(&root) else {
            return Ok(vec![]);
        };
        let id = self.identity()?;
        let mut out = vec![];
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| org_name_ok(n) && root.join(n).join(DB_FILE).exists())
            .collect();
        names.sort();
        for name in names {
            let dir = root.join(&name);
            {
                let conn = db::open(&dir.join(DB_FILE))?;
                db::meta_set(&conn, "cert", &id.cert)?;
                db::meta_set(&conn, "cert_key", &id.key)?;
                for k in ["next_cert", "next_cert_key", "next_cert_at"] {
                    db::meta_del(&conn, k)?;
                }
            }
            out.push((name.clone(), Self::open_at(&dir, org_prefix(&name))?));
        }
        Ok(out)
    }

    fn init_with(dir: &Path, org: &str, id: tls::Identity) -> Result<String, ServerError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(DB_FILE);
        if path.exists() {
            return Err(ServerError::Setup(format!(
                "{} already holds a Seamline server",
                dir.display()
            )));
        }
        let conn = db::open(&path)?;
        db::meta_set(&conn, "cert", &id.cert)?;
        db::meta_set(&conn, "cert_key", &id.key)?;
        db::meta_set(&conn, "org_id", uuid::Uuid::new_v4().as_bytes())?;
        db::meta_set(&conn, "org_name", org.as_bytes())?;
        db::meta_set_json(&conn, "roles", &seamline_proto::org::Role::defaults())?;
        db::meta_set_json(&conn, "policy", &seamline_proto::org::Policy::default())?;
        let _ = db::Log::load(&conn)?;
        let code = api::create_invite(
            &conn,
            &id.hash(),
            "",
            "",
            seamline_proto::org::SUPER_ADMIN,
            &[],
            None,
            seamline_proto::now(),
            None,
        )?
        .1;
        restrict(dir);
        Ok(code)
    }

    /// Opens an initialized data folder; switches to an announced certificate once its delay has
    /// passed.
    pub fn open(dir: &Path) -> Result<Arc<App>, ServerError> {
        Self::open_at(dir, String::new())
    }

    fn open_at(dir: &Path, prefix: String) -> Result<Arc<App>, ServerError> {
        let path = dir.join(DB_FILE);
        if !path.exists() {
            return Err(ServerError::Setup(format!(
                "no Seamline server in {} (run `seamline-server init` first)",
                dir.display()
            )));
        }
        let conn = db::open(&path)?;
        let now = seamline_proto::now();
        if let (Some(at), Some(cert), Some(key)) = (
            db::meta_json::<i64>(&conn, "next_cert_at"),
            db::meta_get(&conn, "next_cert")?,
            db::meta_get(&conn, "next_cert_key")?,
        ) && now - at >= ROTATION_DAYS * 86_400
        {
            finish_rotation(&conn, &cert, &key)?;
        }
        db::prune_log(&conn, now)?;
        db::migrate_roles(&conn)?;
        let log = db::Log::load(&conn)?;
        let cert = seamline_crypto::sha256(
            &db::meta_get(&conn, "cert")?
                .ok_or_else(|| ServerError::Setup("no certificate".into()))?,
        );
        let moved = db::meta_get(&conn, MOVED_TO)?.and_then(|b| String::from_utf8(b).ok());
        // 0.5.5 (Cleis D-300): since when this place holds the organization. Written by
        // `restore`; for a server that already ran, the file's own date (on Windows, the copy
        // made when the organization was moved here).
        if db::meta_json::<i64>(&conn, HERE_SINCE).is_none() {
            let born = std::fs::metadata(&path)
                .and_then(|m| m.created().or_else(|_| m.modified()))
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(now, |d| d.as_secs() as i64);
            db::meta_set_json(&conn, HERE_SINCE, &born)?;
        }
        Ok(Arc::new(App {
            moved: Mutex::new(moved),
            changes: tokio::sync::watch::channel(0).0,
            db: Mutex::new(conn),
            log: Mutex::new(log),
            cert,
            dir: dir.to_owned(),
            failures: Mutex::new(HashMap::new()),
            settings: std::sync::RwLock::new(
                config::Config::load(dir).map_err(ServerError::Setup)?,
            ),
            keys: oidc::KeyCache::default(),
            outbox: Mutex::new(None),
            storage: Mutex::new(storage::State::default()),
            prefix,
            relocating: Mutex::new(None),
        }))
    }

    pub fn identity(&self) -> Result<tls::Identity, ServerError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        Ok(tls::Identity {
            cert: db::meta_get(&conn, "cert")?.unwrap_or_default(),
            key: db::meta_get(&conn, "cert_key")?.unwrap_or_default(),
        })
    }

    /// Counts a failed sign-in or join from `ip`; true when it should be refused (more than 20
    /// failures in 10 minutes).
    pub fn too_many_failures(&self, ip: IpAddr, failed: bool) -> bool {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        // Addresses with no recent failure are forgotten (the table does not grow forever).
        if f.len() > 1024 {
            f.retain(|_, l| l.iter().any(|t| t.elapsed().as_secs() < 600));
        }
        let list = f.entry(ip).or_default();
        list.retain(|t| t.elapsed().as_secs() < 600);
        if failed {
            list.push(Instant::now());
        }
        list.len() > 20
    }

    /// Writes an event if the policy records it.
    pub fn record(
        &self,
        conn: &Connection,
        event: seamline_proto::org::Event,
    ) -> Result<(), ApiErr> {
        if !db::policy(conn).records(event.action) {
            return Ok(());
        }
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(conn, &event)?;
        Ok(())
    }

    /// A new invitation code for the server's current certificate (command line).
    /// 21/12/2026: the members removed with this e-mail, erased (their line, keys, accesses,
    /// codes, sessions); the activity log keeps their events. Returns (erased, still members).
    pub fn purge_member(&self, email: &str) -> Result<(usize, usize), ServerError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let found: Vec<(String, bool)> = conn
            .prepare("SELECT id, revoked IS NOT NULL FROM members WHERE lower(email) = lower(?1)")?
            .query_map([email.trim()], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        let tx = conn.unchecked_transaction()?;
        let mut gone = 0;
        for (id, _) in found.iter().filter(|(_, revoked)| *revoked) {
            for t in [
                "access",
                "admin_keys",
                "super_keys",
                "codes",
                "code_sends",
                "pin_ok",
                "published",
                "member_keys",
                "join_groups",
                "sessions",
                "remembered",
            ] {
                tx.execute(&format!("DELETE FROM {t} WHERE member = ?1"), [id])?;
            }
            tx.execute("DELETE FROM invites WHERE member = ?1", [id])?;
            tx.execute("UPDATE spaces SET owner = NULL WHERE owner = ?1", [id])?;
            gone += tx.execute("DELETE FROM members WHERE id = ?1", [id])?;
        }
        if gone > 0 {
            serverlog::note(
                &tx,
                "info",
                "Admin",
                &format!(
                    "member-purge: {gone} removed member(s) erased ({})",
                    email.trim()
                ),
                "",
                "",
            );
        }
        tx.commit()?;
        Ok((gone, found.iter().filter(|(_, r)| !*r).count()))
    }

    pub fn invite(&self, name: &str, email: &str, role: &str) -> Result<String, ServerError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        Ok(api::create_invite(
            &conn,
            &self.cert,
            name,
            email,
            role,
            &[],
            None,
            seamline_proto::now(),
            None,
        )?
        .1)
    }
}

/// Makes the new certificate the current one.
pub fn finish_rotation(conn: &Connection, cert: &[u8], key: &[u8]) -> rusqlite::Result<()> {
    db::meta_set(conn, "cert", cert)?;
    db::meta_set(conn, "cert_key", key)?;
    db::meta_del(conn, "next_cert")?;
    db::meta_del(conn, "next_cert_key")?;
    db::meta_del(conn, "next_cert_at")
}

/// The SID in the answer of `whoami /user /fo csv /nh` (`"name","S-1-…"`).
#[cfg(any(windows, test))]
fn sid_in(csv: &str) -> Option<String> {
    let sid = csv.trim().rsplit(',').next()?.trim_matches('"');
    (sid.starts_with("S-1-") && sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-'))
        .then(|| sid.to_owned())
}

/// The data folder is for the service account alone.
pub(crate) fn restrict(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    // Audit S-7: on Windows, the folder stops inheriting (ProgramData is readable by every
    // account) and keeps SYSTEM, the Administrators and the account that made it.
    #[cfg(windows)]
    {
        // 0.5.10: by its SID: the name made from USERDOMAIN is unknown in some sessions (over
        // SSH), and icacls then changed nothing at all.
        let me = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .ok()
            .and_then(|o| sid_in(&String::from_utf8_lossy(&o.stdout)))
            .map(|sid| format!("*{sid}:(OI)(CI)F"));
        let mut args = vec![
            dir.as_os_str().to_owned(),
            "/inheritance:r".into(),
            "/grant:r".into(),
            "*S-1-5-18:(OI)(CI)F".into(),
            "/grant:r".into(),
            "*S-1-5-32-544:(OI)(CI)F".into(),
        ];
        if let Some(me) = me {
            args.push("/grant:r".into());
            args.push(me.into());
        }
        let _ = std::process::Command::new("icacls")
            .args(&args)
            .stdout(std::process::Stdio::null())
            .status();
    }
}

/// Invitation code for a token and certificate.
pub fn code_for(token: [u8; 10], cert: &[u8; 32]) -> String {
    Invitation {
        token,
        pin: cert[..10].try_into().expect("10 bytes"),
    }
    .code()
}

/// Serves HTTPS on `listener` until `shutdown` resolves.
pub async fn serve(
    app: Arc<App>,
    listener: TcpListener,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), ServerError> {
    serve_all(app, vec![listener], shutdown).await
}

/// Serves HTTPS on every listener until `shutdown` resolves (D-63).
pub async fn serve_all(
    app: Arc<App>,
    listeners: Vec<TcpListener>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), ServerError> {
    let hosted = app.open_hosted()?;
    serve_with(app, hosted, listeners, shutdown).await
}

/// Serves the server's organization and those it hosts (S-08, from `App::open_hosted`).
pub async fn serve_with(
    app: Arc<App>,
    hosted: Vec<(String, Arc<App>)>,
    listeners: Vec<TcpListener>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), ServerError> {
    let config = app
        .identity()?
        .server_config()
        .map_err(ServerError::Setup)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let started = format!("Started · {}", env!("CARGO_PKG_VERSION"));
    app.note("info", "Server", &started, "");
    for (_, h) in &hosted {
        h.note("info", "Server", &started, "");
    }
    // S-19: what the log keeps beyond the policy's days goes each day, not only at a start.
    let kept: Vec<Arc<App>> = std::iter::once(app.clone())
        .chain(hosted.iter().map(|(_, h)| h.clone()))
        .collect();
    let pruned = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(24 * 3600)).await;
            for a in &kept {
                a.prune();
            }
        }
    });
    let mut router = api::router(app.clone());
    // S-08: the hosted organizations, each its own API under its prefix.
    for (_, h) in hosted {
        router = router.nest(&h.prefix.clone(), api::router(h));
    }
    let tasks: Vec<_> = listeners
        .into_iter()
        .map(|l| tokio::spawn(accept_loop(l, acceptor.clone(), router.clone())))
        .collect();
    shutdown.await;
    pruned.abort();
    for t in tasks {
        t.abort();
    }
    Ok(())
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    router: axum::Router,
) {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        // At most MAX_CONNECTIONS at once (audit S-4); the next ones wait.
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp))
                    .await
            else {
                return;
            };
            let svc = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(Peer(peer));
                    router.clone().oneshot(req)
                },
            );
            // A request's headers must arrive within 15 s; a connection lives 10 min at most.
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(15))
                .serve_connection(hyper_util::rt::TokioIo::new(tls), svc);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(600), conn).await;
        });
    }
}

/// Days since 1970-01-01 → (year, month, day).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Runs the automatic backups of the configuration until the process ends.
pub async fn backup_loop(app: Arc<App>, dir: PathBuf, every_hours: u32, keep: u32) {
    let every = std::time::Duration::from_secs(u64::from(every_hours.max(1)) * 3600);
    app.storage
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .backups_dir = Some(dir.clone());
    loop {
        let a = app.clone();
        let (d, k) = (dir.clone(), keep);
        match tokio::task::spawn_blocking(move || a.backup_to(&d, k)).await {
            Ok(Ok(p)) => {
                println!("backup: {}", p.display());
                let mb = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0) as f64 / 1e6;
                app.note(
                    "done",
                    "Backup",
                    &format!("Automatic backup · {mb:.1} MB"),
                    "",
                );
                storage::copy_out(app.clone(), p).await;
            }
            Ok(Err(e)) => {
                eprintln!("backup failed: {e}");
                app.note("error", "Backup", "Automatic backup failed", &e.to_string());
            }
            Err(e) => {
                eprintln!("backup failed: {e}");
                app.note("error", "Backup", "Automatic backup failed", &e.to_string());
            }
        }
        tokio::time::sleep(every).await;
    }
}

impl App {
    /// Drops what the policy no longer keeps: the activity log's old events, and the rows of a
    /// re-encryption never finished.
    pub fn prune(&self) {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let now = seamline_proto::now();
        let _ = db::prune_log(&conn, now);
        let _ = conn.execute("DELETE FROM rekey_rows WHERE at < ?1", [now - 86_400]);
        // Codes out of date for a month (a name and an e-mail each).
        let _ = conn.execute(
            "DELETE FROM invites WHERE expires < ?1",
            [now - 30 * 86_400],
        );
        // S-20: those left by members removed before their codes went with them.
        if crate::local::replaying().is_none() {
            let _ = conn.execute(
                "DELETE FROM invites WHERE created_by IN (SELECT id FROM members WHERE revoked IS NOT NULL)
                    OR member IN (SELECT id FROM members WHERE revoked IS NOT NULL)",
                [],
            );
        }
    }

    /// Keeps verification codes in `outbox` instead of sending them (tests).
    pub fn capture_codes(&self) {
        if let Ok(mut o) = self.outbox.lock() {
            *o = Some(vec![]);
        }
    }

    /// Codes kept since `capture_codes`.
    pub fn sent_codes(&self) -> Vec<delivery::Sent> {
        self.outbox
            .lock()
            .ok()
            .and_then(|o| o.clone())
            .unwrap_or_default()
    }

    /// A test SMS with the settings saved (blocking). A test server keeps it in its outbox, as
    /// codes. (E-mail retired on 03/12/2026, D-195.)
    pub fn send_test(&self, to: &str) -> Result<(), String> {
        if let Ok(mut o) = self.outbox.lock()
            && let Some(v) = o.as_mut()
        {
            v.push(delivery::Sent {
                to: delivery::To::Phone(to.to_owned()),
                code: "test".into(),
            });
            return Ok(());
        }
        let cfg = self.config();
        let org = self.org_name();
        delivery::send_sms_text(
            &cfg.sms.ok_or("SMS is not set up")?,
            to,
            &format!("Seamline: SMS works for {org}."),
        )
    }

    /// The configuration as it is now (a copy).
    pub fn config(&self) -> config::Config {
        self.settings
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Changes the sending sections, writes `seamline-server.toml` again and applies them at once.
    pub fn set_sending(&self, f: impl FnOnce(&mut config::Config)) -> Result<(), String> {
        let mut c = self.settings.write().unwrap_or_else(|e| e.into_inner());
        let mut next = c.clone();
        f(&mut next);
        next.save(&self.dir).map_err(|e| e.to_string())?;
        *c = next;
        Ok(())
    }

    /// The organization's name.
    pub fn org_name(&self) -> String {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8(
            db::meta_get(&conn, "org_name")
                .ok()
                .flatten()
                .unwrap_or_default(),
        )
        .unwrap_or_default()
    }

    /// Sends a code by SMS (blocking: call from a blocking task).
    pub fn deliver(&self, to: &delivery::To, code: &str) -> Result<(), String> {
        if let Ok(mut o) = self.outbox.lock()
            && let Some(v) = o.as_mut()
        {
            v.push(delivery::Sent {
                to: to.clone(),
                code: code.to_owned(),
            });
            return Ok(());
        }
        let org = self.org_name();
        match to {
            delivery::To::Phone(p) => {
                let cfg = self.config().sms.ok_or("SMS is not set up on the server")?;
                delivery::send_sms(&cfg, &org, p, code)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sid_read_from_whoami() {
        assert_eq!(
            super::sid_in("\"example\\\\lea\",\"S-1-5-21-1-2-3-1001\"\r\n").as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(super::sid_in("access denied"), None);
    }
}
