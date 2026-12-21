//! 0.5.4 (Cleis mockup 91): the organization lives on its server only. The server says where it
//! keeps the data, makes and lists its backups (Back up now, Restore, Download, Delete) and copies
//! them itself to other places (SFTP, WebDAV), with secrets that never leave it.
//!
//! The SFTP client is the one of Cleis's SFTP place (`cleis-app/src/sftp.rs`, same authors),
//! over `russh` / `russh-sftp`.

use crate::api::Caller;
use crate::{ApiErr, App};
use axum::Json;
use axum::extract::{Query, State as Ax};
use seamline_proto::org::{
    Action, BackupFile, BackupName, CopyChange, CopySpec, CopyView, Perm, PushReply, Storage,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// What the server keeps of its backups and copies while it runs.
#[derive(Debug, Default)]
pub struct State {
    /// Set by the backup loop (a hosted organization has its own folder).
    pub backups_dir: Option<PathBuf>,
    pub runs: HashMap<String, CopyRun>,
    /// Backups made by hand: by whom (file name → member's name).
    pub made_by: HashMap<String, String>,
    /// 0.5.5: the last move of the data folder that failed, and why.
    pub relocate_error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct CopyRun {
    pub last_at: Option<i64>,
    pub error: Option<String>,
    /// The backups seen at the copy after its last run (name, bytes).
    pub files: Vec<(String, u64)>,
}

const PREFIX: &str = "server-";
const SUFFIX: &str = ".db";

impl App {
    /// Where this organization's backups go (`None`: automatic backups off and none made).
    pub fn backups_dir(&self) -> PathBuf {
        if let Some(d) = self
            .storage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .backups_dir
            .clone()
        {
            return d;
        }
        self.config()
            .backups_dir(&self.dir)
            .unwrap_or_else(|| self.dir.join("backups"))
    }
}

/// `server-20261217-031500.db` → seconds since 1970 (UTC).
fn time_of(name: &str) -> Option<i64> {
    let s = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    let (d, t) = s.split_once('-')?;
    if d.len() != 8 || t.len() != 6 {
        return None;
    }
    let y: i64 = d[..4].parse().ok()?;
    let m: i64 = d[4..6].parse().ok()?;
    let day: i64 = d[6..].parse().ok()?;
    let (h, mi, se): (i64, i64, i64) = (
        t[..2].parse().ok()?,
        t[2..4].parse().ok()?,
        t[4..].parse().ok()?,
    );
    // Days from civil (Howard Hinnant's algorithm, public domain).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se)
}

fn is_backup(name: &str) -> bool {
    time_of(name).is_some()
}

/// The server's own backups, newest first.
pub fn listed(dir: &Path) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    is_backup(&n).then(|| (n, e.metadata().map(|m| m.len()).unwrap_or(0)))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v
}

/// Bytes of a folder (the data folder: the organization's file and what goes with it), the
/// backups folder left out when it is inside.
fn size_of(dir: &Path, skip: &Path) -> u64 {
    let mut n = 0;
    if let Ok(r) = std::fs::read_dir(dir) {
        for e in r.flatten() {
            let p = e.path();
            if p == skip {
                continue;
            }
            match e.metadata() {
                Ok(m) if m.is_dir() => n += size_of(&p, skip),
                Ok(m) => n += m.len(),
                Err(_) => {}
            }
        }
    }
    n
}

fn place_of(s: &CopySpec) -> String {
    match s.kind.as_str() {
        "smb" => format!(
            "\\\\{}\\{}",
            s.host.trim_start_matches('\\'),
            s.path.trim_matches(['/', '\\']).replace('/', "\\")
        ),
        "sftp" => {
            let port = if s.port == 0 || s.port == 22 {
                String::new()
            } else {
                format!(":{}", s.port)
            };
            format!("{}@{}{port}:{}", s.user, s.host, s.path)
        }
        _ => s.host.clone(),
    }
}

/// The view the app shows (Settings › Sync & backups of the organization).
pub fn storage_of(app: &App) -> Storage {
    let cfg = app.config();
    let dir = app.backups_dir();
    let st = app.storage.lock().unwrap_or_else(|e| e.into_inner());
    let mut backups: Vec<BackupFile> = listed(&dir)
        .into_iter()
        .map(|(name, bytes)| BackupFile {
            at: time_of(&name).unwrap_or(0),
            by: st.made_by.get(&name).cloned(),
            name,
            bytes,
            copy: None,
        })
        .collect();
    let mut copies = vec![];
    for c in &cfg.copies {
        let run = st.runs.get(&c.id).cloned().unwrap_or_default();
        for (name, bytes) in &run.files {
            backups.push(BackupFile {
                at: time_of(name).unwrap_or(0),
                name: name.clone(),
                bytes: *bytes,
                copy: Some(c.id.clone()),
                by: None,
            });
        }
        copies.push(CopyView {
            id: c.id.clone(),
            kind: c.spec.kind.clone(),
            place: place_of(&c.spec),
            every_hours: c.spec.every_hours,
            last_at: run.last_at,
            error: run.error,
        });
    }
    backups.sort_by(|a, b| b.at.cmp(&a.at).then(a.copy.cmp(&b.copy)));
    let relocating = app
        .relocating
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Storage {
        data_dir: crate::relocate::shown(&app.dir),
        data_bytes: size_of(&app.dir, &dir),
        backups_dir: crate::relocate::shown(&dir),
        relocating,
        relocate_error: st.relocate_error.clone(),
        stack: stack_of(&app.dir.join(crate::STACK_DIR)),
        every_hours: cfg.backups.every_hours,
        keep: cfg.backups.keep,
        backups,
        copies,
    }
}

/// The organization's Stack folder in the data folder, its files and their size (hidden files
/// and folders left out); nothing while the server does not keep it.
pub fn stack_of(dir: &std::path::Path) -> Option<seamline_proto::org::StackPlace> {
    if !dir.is_dir() {
        return None;
    }
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push(e.path()),
                Ok(t) if t.is_file() => {
                    files += 1;
                    bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                }
                _ => {}
            }
        }
    }
    Some(seamline_proto::org::StackPlace {
        dir: crate::relocate::shown(dir),
        files,
        bytes,
    })
}

type Res<T> = Result<Json<T>, ApiErr>;

pub async fn view(Ax(app): Ax<Arc<App>>, caller: Caller) -> Res<Storage> {
    caller.can(Perm::Backups)?;
    Ok(Json(storage_of(&app)))
}

/// Back up now: a backup in the server's folder, then copied to every copy.
pub async fn back_up_now(Ax(app): Ax<Arc<App>>, caller: Caller) -> Res<Storage> {
    caller.can(Perm::Backups)?;
    let dir = app.backups_dir();
    let keep = app.config().backups.keep;
    let a = app.clone();
    let path = tokio::task::spawn_blocking(move || a.backup_to(&dir, keep))
        .await
        .map_err(|e| ApiErr::bad(&e.to_string()))?
        .map_err(|e| ApiErr::bad(&e.to_string()))?;
    let who = {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        app.record(&conn, caller.event(Action::BackedUp))?;
        conn.query_row(
            "SELECT name FROM members WHERE id = ?1",
            [caller.id.to_string()],
            |r| r.get::<_, String>(0),
        )
        .unwrap_or_default()
    };
    if let Some(n) = path.file_name().and_then(|n| n.to_str()) {
        app.storage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .made_by
            .insert(n.to_owned(), who);
    }
    copy_out(app.clone(), path).await;
    Ok(Json(storage_of(&app)))
}

fn named(app: &App, name: &str) -> Result<PathBuf, ApiErr> {
    if !is_backup(name) || name.contains(['/', '\\']) {
        return Err(ApiErr::bad("Not a backup of this server."));
    }
    let p = app.backups_dir().join(name);
    if !p.is_file() {
        return Err(ApiErr::not_found("This backup is not there any more."));
    }
    Ok(p)
}

/// Download: the backup's bytes (sealed data, like `/v1/backup`).
pub async fn file(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Query(q): Query<BackupName>,
) -> Result<Vec<u8>, ApiErr> {
    caller.can(Perm::Backups)?;
    let p = named(&app, &q.name)?;
    std::fs::read(p).map_err(|e| ApiErr::bad(&e.to_string()))
}

/// Restore…: one of the server's own backups put back (as `/v1/restore`).
pub async fn restore_named(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(q): Json<BackupName>,
) -> Res<PushReply> {
    let p = named(&app, &q.name)?;
    let bytes = std::fs::read(p).map_err(|e| ApiErr::bad(&e.to_string()))?;
    crate::api::restore_bytes(&app, &caller, &bytes)
}

pub async fn delete(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(q): Json<BackupName>,
) -> Res<Storage> {
    caller.can(Perm::Backups)?;
    let p = named(&app, &q.name)?;
    std::fs::remove_file(p).map_err(|e| ApiErr::bad(&e.to_string()))?;
    Ok(Json(storage_of(&app)))
}

/// Add a copy, put another place in place of one (Move…), or Disconnect.
pub async fn copies(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(c): Json<CopyChange>,
) -> Res<Storage> {
    caller.can(Perm::Backups)?;
    if let Some(spec) = &c.spec {
        if !matches!(spec.kind.as_str(), "sftp" | "webdav" | "smb") {
            return Err(ApiErr::bad(
                "A copy goes to SFTP, to a WebDAV folder or to a network share.",
            ));
        }
        if spec.host.trim().is_empty() {
            return Err(ApiErr::bad("Where should the copies go?"));
        }
    }
    let mut spec = c.spec.clone();
    // An SFTP machine's key is kept at the first connection (shown in the app).
    if let Some(s) = spec.as_mut()
        && s.host_key.is_empty()
    {
        s.host_key = if s.kind == "sftp" {
            sftp::host_key(s).await
        } else if s.kind == "smb" {
            // Nothing to pin: the share and the account are checked by writing there.
            smb_share::check(s).await.map(|()| String::new())
        } else {
            let x = s.clone();
            tokio::task::spawn_blocking(move || webdav::first_sight(&x))
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
        }
        .map_err(|e| ApiErr::bad(&e))?;
    }
    if let Some(s) = spec.as_mut() {
        // A Move… keeps the secret when none is given again.
        if let Some(id) = &c.id
            && s.password.is_empty()
            && s.key.is_empty()
            && let Some(old) = app.config().copies.iter().find(|x| &x.id == id)
        {
            s.password = old.spec.password.clone();
            s.key = old.spec.key.clone();
        }
        if s.every_hours == 0 {
            s.every_hours = 24;
        }
    }
    let id = c.id.clone();
    app.set_sending(|cfg| {
        if c.remove {
            cfg.copies.retain(|x| Some(&x.id) != id.as_ref());
            return;
        }
        let Some(spec) = spec.clone() else { return };
        match id
            .as_ref()
            .and_then(|id| cfg.copies.iter_mut().find(|x| &x.id == id))
        {
            Some(x) => x.spec = spec,
            None => cfg.copies.push(crate::config::Copy {
                id: uuid::Uuid::new_v4().to_string(),
                spec,
            }),
        }
    })
    .map_err(|e| ApiErr::bad(&e))?;
    if c.remove
        && let Some(id) = &id
    {
        app.storage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .runs
            .remove(id);
    } else if let Some(p) = listed(&app.backups_dir()).first() {
        // The newest backup goes to the new place at once.
        copy_out(app.clone(), app.backups_dir().join(&p.0)).await;
    }
    Ok(Json(storage_of(&app)))
}

/// The backup `file` copied to every copy, the oldest there removed beyond `keep`; each copy's
/// outcome kept for the view.
pub async fn copy_out(app: Arc<App>, file: PathBuf) {
    let cfg = app.config();
    let keep = cfg.backups.keep.max(1) as usize;
    for c in cfg.copies {
        let r = match c.spec.kind.as_str() {
            "sftp" => sftp::put(&c.spec, &file, keep).await,
            "smb" => smb_share::put(&c.spec, &file, keep).await,
            _ => {
                let (spec, f) = (c.spec.clone(), file.clone());
                tokio::task::spawn_blocking(move || webdav::put(&spec, &f, keep))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
            }
        };
        if let Err(e) = &r {
            app.note(
                "warning",
                "Copies",
                &format!("Copy to {} failed", place_of(&c.spec)),
                e,
            );
        }
        let mut st = app.storage.lock().unwrap_or_else(|e| e.into_inner());
        let run = st.runs.entry(c.id.clone()).or_default();
        run.last_at = Some(crate::local::now());
        match r {
            Ok(files) => {
                run.error = None;
                run.files = files;
            }
            Err(e) => {
                eprintln!("copy {}: {e}", place_of(&c.spec));
                run.error = Some(e);
            }
        }
    }
}

mod sftp {
    use super::*;
    use russh::client;
    use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
    use russh_sftp::client::SftpSession;
    use std::sync::Mutex;

    struct Checker {
        expected: String,
        seen: Arc<Mutex<String>>,
    }

    impl client::Handler for Checker {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            let fp = key.public_key().fingerprint(HashAlg::Sha256).to_string();
            if let Ok(mut s) = self.seen.lock() {
                *s = fp.clone();
            }
            Ok(self.expected.is_empty() || self.expected == fp)
        }
    }

    async fn open(s: &CopySpec) -> Result<(SftpSession, String), String> {
        let seen = Arc::new(Mutex::new(String::new()));
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let handler = Checker {
            expected: s.host_key.clone(),
            seen: seen.clone(),
        };
        let port = if s.port == 0 { 22 } else { s.port };
        let connect = client::connect(config, (s.host.as_str(), port), handler);
        let mut session = match tokio::time::timeout(Duration::from_secs(20), connect).await {
            Err(_) => return Err(format!("{}: no answer", s.host)),
            Ok(Ok(x)) => x,
            Ok(Err(e)) => {
                let got = seen.lock().map(|x| x.clone()).unwrap_or_default();
                if !s.host_key.is_empty() && !got.is_empty() && got != s.host_key {
                    return Err(format!("{}: its key changed ({got})", s.host));
                }
                return Err(format!("{}: {e}", s.host));
            }
        };
        let auth = if s.key.trim().is_empty() {
            session
                .authenticate_password(s.user.clone(), s.password.clone())
                .await
        } else {
            let pass = (!s.password.is_empty()).then_some(s.password.as_str());
            let key =
                decode_secret_key(s.key.trim(), pass).map_err(|e| format!("private key: {e}"))?;
            let hash = session
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            session
                .authenticate_publickey(
                    s.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
        }
        .map_err(|e| e.to_string())?;
        if !auth.success() {
            return Err(format!("{} refused the sign-in", s.host));
        }
        let channel = session
            .channel_open_session()
            .await
            .map_err(|e| e.to_string())?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| e.to_string())?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| format!("SFTP: {e}"))?;
        let fp = seen.lock().map(|x| x.clone()).unwrap_or_default();
        Ok((sftp, fp))
    }

    pub async fn host_key(s: &CopySpec) -> Result<String, String> {
        let (sftp, fp) = open(s).await?;
        let _ = sftp.close().await;
        Ok(fp)
    }

    fn join(dir: &str, name: &str) -> String {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!("{}/{name}", dir.trim_end_matches('/'))
        }
    }

    /// Written beside, then renamed (never seen half written); the oldest removed past `keep`.
    pub async fn put(s: &CopySpec, file: &Path, keep: usize) -> Result<Vec<(String, u64)>, String> {
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("no file name")?
            .to_owned();
        let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
        let (sftp, _) = open(s).await?;
        let dir = s.path.trim_end_matches('/').to_owned();
        if !dir.is_empty() && !sftp.try_exists(dir.clone()).await.unwrap_or(true) {
            sftp.create_dir(dir.clone())
                .await
                .map_err(|e| format!("{dir}: {e}"))?;
        }
        let path = join(&dir, &name);
        let part = format!("{path}.part");
        {
            use tokio::io::AsyncWriteExt;
            let err = |e: &dyn std::fmt::Display| format!("{part}: {e}");
            let mut f = sftp.create(part.clone()).await.map_err(|e| err(&e))?;
            // 32 KiB requests: Windows' sftp-server fails larger ones.
            for piece in bytes.chunks(32 * 1024) {
                f.write_all(piece).await.map_err(|e| err(&e))?;
            }
            f.shutdown().await.map_err(|e| err(&e))?;
        }
        let _ = sftp.remove_file(path.clone()).await;
        sftp.rename(part, path.clone())
            .await
            .map_err(|e| format!("{path}: {e}"))?;
        let list = if dir.is_empty() {
            ".".to_owned()
        } else {
            dir.clone()
        };
        let mut files: Vec<(String, u64)> = sftp
            .read_dir(list)
            .await
            .map_err(|e| e.to_string())?
            .filter_map(|e| {
                let n = e.file_name();
                is_backup(&n).then(|| (n, e.metadata().size.unwrap_or(0)))
            })
            .collect();
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (old, _) in files.iter().skip(keep) {
            let _ = sftp.remove_file(join(&dir, old)).await;
        }
        files.truncate(keep);
        let _ = sftp.close().await;
        Ok(files)
    }
}

mod smb_share {
    //! 0.5.5 (Cleis D-300): a network share of the local network (a NAS over SMB 2/3), reached
    //! with the account given, by the pure Rust client `smb` (no share mounted on the machine:
    //! the same on Windows, Linux, a QNAP and a Mac).
    use super::*;
    use futures_util::StreamExt;
    use smb::{
        Client, ClientConfig, CreateDisposition, CreateOptions, DirAccessMask, Directory,
        FileAccessMask, FileAttributes, FileCreateArgs, FileDirectoryInformation,
        FileDispositionInformation, UncPath,
    };
    use std::str::FromStr;

    /// `\\host\share` and the folders under it (`Backups\Cleis`).
    fn place(s: &CopySpec) -> Result<(UncPath, Vec<String>), String> {
        let host = s
            .host
            .trim()
            .trim_start_matches('\\')
            .trim_end_matches('\\');
        if host.is_empty() {
            return Err("Which machine holds the share?".into());
        }
        if !seamline_net::is_private_host(host) {
            return Err("A network share is for a machine of the local network".into());
        }
        let mut parts = s
            .path
            .split(['/', '\\'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_owned);
        let share = parts
            .next()
            .ok_or("Which share? (its name, then its folders)")?;
        let unc = UncPath::from_str(&format!(r"\\{host}\{share}")).map_err(|e| e.to_string())?;
        Ok((unc, parts.collect()))
    }

    async fn connect(s: &CopySpec) -> Result<(Client, UncPath, Vec<String>), String> {
        let (unc, folders) = place(s)?;
        let client = Client::new(ClientConfig::default());
        tokio::time::timeout(
            Duration::from_secs(20),
            client.share_connect(&unc, s.user.trim(), s.password.clone()),
        )
        .await
        .map_err(|_| format!("{}: no answer", s.host))?
        .map_err(|e| refused(&e.to_string()))?;
        Ok((client, unc, folders))
    }

    fn refused(e: &str) -> String {
        let l = e.to_ascii_lowercase();
        if l.contains("logon") || l.contains("access") || l.contains("denied") {
            "The share refused the user or the password".into()
        } else {
            e.to_owned()
        }
    }

    /// The folders under the share made, one by one (already there: kept).
    async fn make_folders(
        client: &Client,
        unc: &UncPath,
        folders: &[String],
    ) -> Result<String, String> {
        let mut at = String::new();
        for f in folders {
            if !at.is_empty() {
                at.push('\\');
            }
            at.push_str(f);
            let args = FileCreateArgs::make_open_existing(
                DirAccessMask::new().with_list_directory(true).into(),
            )
            .with_disposition(CreateDisposition::OpenIf)
            .with_attributes(FileAttributes::new().with_directory(true))
            .with_options(CreateOptions::new().with_directory_file(true));
            let r = client
                .create_file(&unc.clone().with_path(&at), &args)
                .await
                .map_err(|e| refused(&e.to_string()))?;
            let _ = r.unwrap_dir().close().await;
        }
        Ok(at)
    }

    fn join(dir: &str, name: &str) -> String {
        if dir.is_empty() {
            name.to_owned()
        } else {
            format!(r"{dir}\{name}")
        }
    }

    /// The share reached and written to (a small file made, then removed).
    pub async fn check(s: &CopySpec) -> Result<(), String> {
        let (client, unc, folders) = connect(s).await?;
        let dir = make_folders(&client, &unc, &folders).await?;
        let probe = join(&dir, ".seamline-check");
        let f = client
            .create_file(
                &unc.clone().with_path(&probe),
                &FileCreateArgs::make_overwrite(FileAttributes::new(), CreateOptions::new()),
            )
            .await
            .map_err(|e| refused(&e.to_string()))?
            .unwrap_file();
        f.set_info(FileDispositionInformation {
            delete_pending: true.into(),
        })
        .await
        .map_err(|e| e.to_string())?;
        let _ = f.close().await;
        let _ = client.close().await;
        Ok(())
    }

    /// The backup written there (by blocks), then the folder listed and the oldest removed
    /// past `keep`.
    pub async fn put(s: &CopySpec, file: &Path, keep: usize) -> Result<Vec<(String, u64)>, String> {
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("no file name")?
            .to_owned();
        let f = file.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || std::fs::read(f))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let (client, unc, folders) = connect(s).await?;
        let dir = make_folders(&client, &unc, &folders).await?;
        // Written under a temporary name, renamed once whole: a cut copy never looks like a
        // backup.
        let part = join(&dir, &format!("{name}.part"));
        let f = client
            .create_file(
                &unc.clone().with_path(&part),
                &FileCreateArgs::make_overwrite(FileAttributes::new(), CreateOptions::new()),
            )
            .await
            .map_err(|e| refused(&e.to_string()))?
            .unwrap_file();
        let mut at = 0usize;
        while at < bytes.len() {
            let end = (at + 512 * 1024).min(bytes.len());
            let n = f
                .write_block(&bytes[at..end], at as u64, None)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("The share took nothing".into());
            }
            at += n;
        }
        f.set_info(smb::FileRenameInformation {
            replace_if_exists: true.into(),
            root_directory: 0,
            file_name: join(&dir, &name).as_str().into(),
        })
        .await
        .map_err(|e| e.to_string())?;
        let _ = f.close().await;
        let mut files = listing(&client, &unc, &dir).await?;
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (old, _) in files.iter().skip(keep) {
            if let Ok(r) = client
                .create_file(
                    &unc.clone().with_path(&join(&dir, old)),
                    &FileCreateArgs::make_open_existing(FileAccessMask::new().with_delete(true)),
                )
                .await
            {
                let f = r.unwrap_file();
                let _ = f
                    .set_info(FileDispositionInformation {
                        delete_pending: true.into(),
                    })
                    .await;
                let _ = f.close().await;
            }
        }
        files.truncate(keep);
        let _ = client.close().await;
        Ok(files)
    }

    async fn listing(
        client: &Client,
        unc: &UncPath,
        dir: &str,
    ) -> Result<Vec<(String, u64)>, String> {
        let d = client
            .create_file(
                &unc.clone().with_path(dir),
                &FileCreateArgs::make_list_dir(),
            )
            .await
            .map_err(|e| e.to_string())?
            .unwrap_dir();
        let d = Arc::new(d);
        let mut out = vec![];
        {
            let mut it = Directory::query::<FileDirectoryInformation>(&d, "*")
                .await
                .map_err(|e| e.to_string())?;
            while let Some(e) = it.next().await {
                let Ok(e) = e else { continue };
                let n = e.file_name.to_string();
                if is_backup(&n) {
                    out.push((n, e.end_of_file));
                }
            }
        }
        let _ = d.close().await;
        Ok(out)
    }
}

mod webdav {
    //! Over `seamline-net` (the NAS's own certificate, pinned at the first connection), as
    //! Cleis's NAS place (`cleis-app/src/webdav.rs`).
    use super::*;
    use seamline_net::{Client, Trust};

    /// The address's `host:port`, its folder, and whether it is plain HTTP (0.5.5: a NAS of the
    /// local network only).
    fn split(url: &str) -> Result<(String, String, bool), String> {
        let url = url.trim();
        let (rest, plain) = if let Some(r) = url.strip_prefix("https://") {
            (r, false)
        } else if let Some(r) = url.strip_prefix("http://") {
            (r, true)
        } else {
            return Err("The address starts with https:// or http://".into());
        };
        let (host, path) = match rest.split_once('/') {
            Some((h, p)) => (h.to_owned(), format!("/{}", p.trim_end_matches('/'))),
            None => (rest.to_owned(), String::new()),
        };
        let bare = if host.starts_with('[') {
            host.split(']').next().unwrap_or("").trim_start_matches('[')
        } else {
            host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h)
        };
        if plain && !seamline_net::is_private_host(bare) {
            return Err("http:// is only for a NAS of the local network: use https://".into());
        }
        let has_port = if host.starts_with('[') {
            host.contains("]:")
        } else {
            host.contains(':')
        };
        let host = if has_port {
            host
        } else {
            format!("{host}:{}", if plain { 80 } else { 443 })
        };
        Ok((host, path, plain))
    }

    fn encode(path: &str) -> String {
        path.split('/')
            .map(|seg| {
                let mut out = String::new();
                for b in seg.bytes() {
                    if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                        out.push(b as char);
                    } else {
                        out.push_str(&format!("%{b:02X}"));
                    }
                }
                out
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    struct Dav {
        client: Client,
        base: String,
        auth: String,
        plain: bool,
    }

    impl Dav {
        fn new(s: &CopySpec) -> Result<Self, String> {
            use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
            let (host, base, plain) = split(&s.host)?;
            let trust = match HEXLOWER_PERMISSIVE
                .decode(s.host_key.as_bytes())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            {
                Some(pin) => Trust::Pinned(vec![pin]),
                None => Trust::FirstSight,
            };
            let mut client = Client::new(&host, trust);
            client.timeout = Duration::from_secs(120);
            Ok(Dav {
                client,
                base,
                plain,
                auth: format!(
                    "Basic {}",
                    BASE64.encode(format!("{}:{}", s.user, s.password).as_bytes())
                ),
            })
        }

        fn call(
            &self,
            method: &str,
            file: &str,
            extra: &[(&str, &str)],
            body: Option<&[u8]>,
        ) -> Result<seamline_net::Response, String> {
            let path = encode(&format!("{}/{}", self.base, file));
            let mut h = vec![("Authorization", self.auth.as_str())];
            h.extend_from_slice(extra);
            let r = if self.plain {
                self.client.request_plain(method, &path, &h, body)
            } else {
                self.client.request(method, &path, &h, body)
            }
            .map_err(|e| e.to_string())?;
            match r.status {
                401 | 403 => Err("The server refused the user or the password".into()),
                _ => Ok(r),
            }
        }
    }

    /// The certificate's SHA-256 (hex), kept at the first connection; over plain HTTP
    /// nothing to keep (empty), the folder and the password checked all the same.
    pub fn first_sight(s: &CopySpec) -> Result<String, String> {
        let d = Dav::new(s)?;
        let r = d.call("PROPFIND", "", &[("Depth", "0")], None)?;
        if !(200..300).contains(&r.status) && r.status != 404 {
            return Err(format!("{}: {}", s.host, r.status));
        }
        Ok(if d.plain {
            String::new()
        } else {
            data_encoding::HEXLOWER.encode(&r.cert)
        })
    }

    /// PUT, then the folder listed (Depth 1) and the oldest removed past `keep`.
    pub fn put(s: &CopySpec, file: &Path, keep: usize) -> Result<Vec<(String, u64)>, String> {
        let plain = split(&s.host)?.2;
        if !plain && s.host_key.is_empty() {
            return Err("The server's certificate is not trusted yet".into());
        }
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("no file name")?;
        let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
        let d = Dav::new(s)?;
        let _ = d.call("MKCOL", "", &[], None);
        let r = d.call("PUT", name, &[], Some(&bytes))?;
        if !(200..300).contains(&r.status) {
            return Err(format!("{}: {}", s.host, r.status));
        }
        let r = d.call(
            "PROPFIND",
            "",
            &[("Depth", "1"), ("Content-Type", "application/xml")],
            Some(b"<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><getcontentlength/></prop></propfind>"),
        )?;
        let mut files = listing(&String::from_utf8_lossy(&r.body));
        files.sort_by(|a, b| b.0.cmp(&a.0));
        for (old, _) in files.iter().skip(keep) {
            let _ = d.call("DELETE", old, &[], None);
        }
        files.truncate(keep);
        Ok(files)
    }

    /// The backups in a PROPFIND answer: their names (from `href`) and sizes.
    pub fn listing(xml: &str) -> Vec<(String, u64)> {
        let mut out = vec![];
        for resp in xml.split("response>").skip(1) {
            let Some(href) = between(resp, "href>", "</") else {
                continue;
            };
            let name = href.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            if !is_backup(name) {
                continue;
            }
            let size = between(resp, "getcontentlength>", "</")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            out.push((name.to_owned(), size));
        }
        out
    }

    fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
        let i = s.find(open)? + open.len();
        let j = s[i..].find(close)? + i;
        Some(&s[i..j])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stack_folder_counted() {
        let d = tempfile::tempdir().unwrap();
        let st = d.path().join(crate::STACK_DIR);
        assert_eq!(stack_of(&st), None, "not kept yet");
        std::fs::create_dir_all(st.join("Team Films").join(".cleis")).unwrap();
        std::fs::write(st.join("Team Films").join("Brief.md"), b"# Brief").unwrap();
        std::fs::write(
            st.join("Team Films").join(".cleis").join("index.json"),
            b"{}",
        )
        .unwrap();
        std::fs::write(st.join("Prices.csv"), b"a,b\n").unwrap();
        let p = stack_of(&st).unwrap();
        assert_eq!((p.files, p.bytes), (2, 11));
        assert!(p.dir.ends_with(crate::STACK_DIR));
    }

    /// Against a WebDAV folder over plain HTTP on this machine (never the network):
    /// `SEAMLINE_DAV_TEST=http://127.0.0.1:8099/Backups,user,password cargo test -p
    /// seamline-server a_backup_copied_over_plain_http -- --ignored`.
    #[test]
    #[ignore]
    fn a_backup_copied_over_plain_http() {
        let v = std::env::var("SEAMLINE_DAV_TEST").expect("SEAMLINE_DAV_TEST");
        let p: Vec<&str> = v.split(',').collect();
        let spec = CopySpec {
            kind: "webdav".into(),
            host: p[0].into(),
            user: p[1].into(),
            password: p[2].into(),
            ..Default::default()
        };
        assert_eq!(webdav::first_sight(&spec).unwrap(), "");
        let d = tempfile::tempdir().unwrap();
        let mut kept = vec![];
        for name in ["server-20261217-010000.db", "server-20261218-010000.db"] {
            let f = d.path().join(name);
            std::fs::write(&f, b"backup").unwrap();
            kept = webdav::put(&spec, &f, 1).unwrap();
        }
        assert_eq!(kept, vec![("server-20261218-010000.db".to_owned(), 6)]);
        let mut bad = spec.clone();
        bad.password = "wrong".into();
        assert!(webdav::first_sight(&bad).is_err());
    }

    /// Against a real share of the machine running the tests (never a service of the network):
    /// `SEAMLINE_SMB_TEST=host,share/folder,user,password cargo test -p seamline-server
    /// a_backup_copied_to_a_network_share -- --ignored`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn a_backup_copied_to_a_network_share() {
        let v = std::env::var("SEAMLINE_SMB_TEST").expect("SEAMLINE_SMB_TEST");
        let p: Vec<&str> = v.split(',').collect();
        let spec = CopySpec {
            kind: "smb".into(),
            host: p[0].into(),
            path: p[1].into(),
            user: p[2].into(),
            password: p[3].into(),
            ..Default::default()
        };
        smb_share::check(&spec).await.unwrap();
        let d = tempfile::tempdir().unwrap();
        let mut kept = vec![];
        for (i, name) in [
            "server-20261216-010000.db",
            "server-20261217-010000.db",
            "server-20261218-010000.db",
        ]
        .iter()
        .enumerate()
        {
            let f = d.path().join(name);
            std::fs::write(&f, vec![i as u8; 700_000 + i]).unwrap();
            kept = smb_share::put(&spec, &f, 2).await.unwrap();
        }
        assert_eq!(
            kept,
            vec![
                ("server-20261218-010000.db".to_owned(), 700_002),
                ("server-20261217-010000.db".to_owned(), 700_001),
            ]
        );
        let mut bad = spec.clone();
        bad.password = "wrong".into();
        assert!(smb_share::check(&bad).await.is_err());
    }

    #[test]
    fn a_backup_name_gives_its_time() {
        assert_eq!(time_of("server-19700101-000001.db"), Some(1));
        assert_eq!(time_of("server-20261217-031500.db"), Some(1_797_477_300));
        assert_eq!(time_of("server.db"), None);
        assert_eq!(time_of("server-2026121-031500.db"), None);
    }

    #[test]
    fn a_webdav_listing_keeps_the_backups() {
        let xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/b/</d:href></d:response>
<d:response><d:href>/b/server-20261216-030000.db</d:href><d:propstat><d:prop><d:getcontentlength>42</d:getcontentlength></d:prop></d:propstat></d:response>
<d:response><d:href>/b/notes.txt</d:href></d:response></d:multistatus>"#;
        assert_eq!(
            webdav::listing(xml),
            vec![("server-20261216-030000.db".into(), 42)]
        );
    }

    #[test]
    fn a_place_is_written_as_people_read_it() {
        let s = CopySpec {
            kind: "sftp".into(),
            host: "192.0.2.38".into(),
            user: "backup".into(),
            path: "Cleis-BACKUP".into(),
            ..Default::default()
        };
        assert_eq!(place_of(&s), "backup@192.0.2.38:Cleis-BACKUP");
    }
}
