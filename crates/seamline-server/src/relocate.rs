//! 0.5.5 (Cleis D-300): the server's data folder moved to another folder of the same machine,
//! from the app (Settings › Server › Sync & backups › Move…). The server keeps its address,
//! certificate and service: it copies its data there (the file by `VACUUM INTO`, the rest as
//! it is), leaves a pointer in the old folder, then starts again from the new one. The service
//! keeps naming the old folder (`--data`): the pointer leads on, and what was copied is erased
//! from the old folder once the new one has opened.
//!
//! Also the folders of the machine, for the app's folder dialog (Cleis mockup 61): its disks,
//! the folders of one, a folder made, renamed or removed (empty only).

use crate::api::Caller;
use crate::{ApiErr, App, DB_FILE, ORGS_DIR};
use axum::Json;
use axum::extract::{Query, State as Ax};
use seamline_proto::org::{DiskView, FolderChange, FolderEntry, Folders, Relocate, Storage};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Tests: the copy is made and the pointer left, but the server does not start again.
static HOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Tests: no restart after a move of the data folder (`relocating` cleared instead).
pub fn hold_restart() {
    HOLD.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Left in the old folder: where the data went, and what is still to erase there.
pub const POINTER: &str = "seamline-data-moved.json";

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Pointer {
    pub to: PathBuf,
    pub at: i64,
    /// Names copied from the old folder, erased there after the first start from `to`.
    pub left: Vec<String>,
}

fn read(dir: &Path) -> Option<Pointer> {
    serde_json::from_slice(&std::fs::read(dir.join(POINTER)).ok()?).ok()
}

/// The data folder to use for `dir`: the one a move led to (followed a few times at most), when
/// it holds a server; else `dir` itself.
pub fn follow(dir: &Path) -> PathBuf {
    let mut d = dir.to_path_buf();
    for _ in 0..8 {
        match read(&d) {
            Some(p) if p.to != d && p.to.join(DB_FILE).exists() => d = p.to,
            _ => break,
        }
    }
    d
}

/// After a start from the folder `old` led to: what the move copied is erased from `old` (the
/// pointer stays: the service still names it).
pub fn tidy(old: &Path) {
    let Some(mut p) = read(old) else { return };
    if p.left.is_empty() || !p.to.join(DB_FILE).exists() {
        return;
    }
    for n in std::mem::take(&mut p.left) {
        let path = old.join(&n);
        let _ = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
    }
    let _ = write(old, &p);
}

fn write(dir: &Path, p: &Pointer) -> std::io::Result<()> {
    let tmp = dir.join(format!("{POINTER}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(p).unwrap_or_default())?;
    std::fs::rename(tmp, dir.join(POINTER))
}

/// A path as people read it: Windows' long-path prefix left out (`\\?\E:\…` → `E:\…`).
pub fn shown(p: &Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s
    }
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    if from.is_dir() {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)?.flatten() {
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        }
        Ok(())
    } else {
        std::fs::copy(from, to).map(|_| ())
    }
}

/// Whether `to` can take the data of `from`: an absolute folder, not inside it nor holding it,
/// empty or not there yet.
/// `p` with its nearest existing ancestor made canonical and the missing part added back, so that
/// a folder still to make compares with an existing one in the same spelling (`\\?\D:\…` on
/// Windows, links resolved elsewhere).
fn canon(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(c, |acc, part| acc.join(part));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                at = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}

pub fn check_target(from: &Path, to: &Path) -> Result<(), String> {
    if !to.is_absolute() {
        return Err("Choose a full folder path on the server".into());
    }
    let (f, t) = (canon(from), canon(to));
    if t.starts_with(&f) || f.starts_with(&t) {
        return Err("Choose a folder outside the current data folder".into());
    }
    if to.exists() {
        if !to.is_dir() {
            return Err("This is a file, not a folder".into());
        }
        if std::fs::read_dir(to)
            .map(|mut r| r.next().is_some())
            .unwrap_or(true)
        {
            return Err("Choose an empty folder".into());
        }
    }
    Ok(())
}

/// The data of `app` copied to `to` (the server keeps running; writes are refused meanwhile by
/// `App::relocating`). Returns the names copied, to erase from the old folder later.
pub fn copy_to(app: &App, to: &Path) -> Result<Vec<String>, String> {
    check_target(&app.dir, to)?;
    if std::fs::read_dir(app.dir.join(ORGS_DIR))
        .map(|mut r| r.next().is_some())
        .unwrap_or(false)
    {
        return Err("This server holds other organizations: move its folder over SSH".into());
    }
    std::fs::create_dir_all(to).map_err(|e| e.to_string())?;
    let skip = [
        DB_FILE.to_owned(),
        format!("{DB_FILE}-wal"),
        format!("{DB_FILE}-shm"),
        POINTER.to_owned(),
        ".backup.tmp".to_owned(),
    ];
    let mut left = vec![];
    for e in std::fs::read_dir(&app.dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if skip.contains(&name) {
            continue;
        }
        copy_tree(&e.path(), &to.join(&name)).map_err(|e| format!("{name}: {e}"))?;
        left.push(name);
    }
    let tmp = to.join(format!("{DB_FILE}.part"));
    let _ = std::fs::remove_file(&tmp);
    {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("VACUUM INTO ?1", [tmp.to_string_lossy().as_ref()])
            .map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, to.join(DB_FILE)).map_err(|e| e.to_string())?;
    crate::restrict(to);
    left.extend(skip[..3].iter().cloned());
    Ok(left)
}

fn super_only(app: &App, caller: &Caller) -> Result<(), ApiErr> {
    if !caller.role.is_super() {
        return Err(ApiErr::forbidden(
            "Only a Super Admin moves the server's data.",
        ));
    }
    if !app.prefix.is_empty() {
        return Err(ApiErr::bad(
            "A hosted organization lives in its server's folder.",
        ));
    }
    Ok(())
}

/// `POST /v1/storage/relocate`: the copy starts at once; the answer says it is under way, the
/// server starts again from the new folder when it is done (or says why it stopped).
pub async fn relocate(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(r): Json<Relocate>,
) -> Result<Json<Storage>, ApiErr> {
    super_only(&app, &caller)?;
    let to = PathBuf::from(r.to.trim());
    check_target(&app.dir, &to).map_err(|e| ApiErr::bad(&e))?;
    {
        let mut st = app.relocating.lock().unwrap_or_else(|e| e.into_inner());
        if st.is_some() {
            return Err(ApiErr::bad("The data is already being moved."));
        }
        *st = Some(shown(&to));
    }
    app.storage
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .relocate_error = None;
    let a = app.clone();
    tokio::spawn(async move {
        let b = a.clone();
        let t = to.clone();
        let r = tokio::task::spawn_blocking(move || copy_to(&b, &t))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        match r.and_then(|left| {
            write(
                &a.dir,
                &Pointer {
                    to: to.clone(),
                    at: crate::local::now(),
                    left,
                },
            )
            .map_err(|e| e.to_string())
        }) {
            Ok(()) => {
                eprintln!("data moved to {}: starting again from there", to.display());
                if HOLD.load(std::sync::atomic::Ordering::SeqCst) {
                    *a.relocating.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    return;
                }
                // The answers under way go out first.
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let kind = restart_kind();
                std::thread::spawn(move || crate::selfupdate::restart(kind));
            }
            Err(e) => {
                eprintln!("data not moved: {e}");
                // What was copied is taken back; the data stays where it was.
                let _ = std::fs::remove_dir_all(&to);
                *a.relocating.lock().unwrap_or_else(|e| e.into_inner()) = None;
                a.storage
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .relocate_error = Some(e);
            }
        }
    });
    Ok(Json(crate::storage::storage_of(&app)))
}

fn restart_kind() -> crate::selfupdate::Restart {
    #[cfg(windows)]
    {
        crate::selfupdate::Restart::Service
    }
    #[cfg(not(windows))]
    {
        crate::selfupdate::Restart::Exec(
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("seamline-server")),
        )
    }
}

#[derive(serde::Deserialize)]
pub struct AtQuery {
    #[serde(default)]
    at: String,
}

/// `GET /v1/storage/folders?at=`: the machine's disks, and the folders of `at` (hidden and
/// system folders left out).
pub async fn folders(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Query(q): Query<AtQuery>,
) -> Result<Json<Folders>, ApiErr> {
    super_only(&app, &caller)?;
    let at = q.at.trim().to_owned();
    let r = tokio::task::spawn_blocking(move || list(&at))
        .await
        .map_err(|e| ApiErr::bad(&e.to_string()))?;
    r.map(Json).map_err(|e| ApiErr::bad(&e))
}

fn list(at: &str) -> Result<Folders, String> {
    let mut out = Folders {
        at: at.to_owned(),
        disks: disks(),
        folders: vec![],
    };
    if at.is_empty() {
        return Ok(out);
    }
    let dir = Path::new(at);
    for e in std::fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !e.file_type().is_ok_and(|t| t.is_dir()) || hidden(&name) {
            continue;
        }
        let empty = std::fs::read_dir(e.path())
            .map(|mut r| r.next().is_none())
            .unwrap_or(false);
        out.folders.push(FolderEntry { name, empty });
    }
    out.folders.sort_by_key(|f| f.name.to_lowercase());
    Ok(out)
}

fn hidden(name: &str) -> bool {
    name.starts_with('.')
        || name.starts_with('$')
        || name.starts_with('@')
        || matches!(
            name,
            "System Volume Information" | "Recovery" | "lost+found" | "proc" | "sys" | "dev"
        )
}

fn space(p: &Path) -> (u64, u64) {
    (
        fs4::available_space(p).unwrap_or(0),
        fs4::total_space(p).unwrap_or(0),
    )
}

/// The disks worth keeping data on: Windows' drive letters; elsewhere the mounted file systems
/// of 1 GiB or more, the system's own left out (a QNAP's volumes by their share name).
pub fn disks() -> Vec<DiskView> {
    let mut v = vec![];
    #[cfg(windows)]
    for c in b'C'..=b'Z' {
        let mount = format!("{}:\\", c as char);
        let p = Path::new(&mount);
        if p.exists() {
            let (free, total) = space(p);
            v.push(DiskView {
                name: format!("{}:", c as char),
                mount,
                free,
                total,
            });
        }
    }
    #[cfg(not(windows))]
    {
        let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
        let skip_fs = [
            "proc",
            "sysfs",
            "tmpfs",
            "devtmpfs",
            "devpts",
            "cgroup",
            "cgroup2",
            "overlay",
            "squashfs",
            "securityfs",
            "debugfs",
            "tracefs",
            "mqueue",
            "pstore",
            "bpf",
            "autofs",
            "configfs",
            "fusectl",
            "hugetlbfs",
            "ramfs",
            "nsfs",
            "efivarfs",
            "binfmt_misc",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for line in mounts.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (Some(mount), Some(fs)) = (f.get(1), f.get(2)) else {
                continue;
            };
            let mount = mount.replace("\\040", " ");
            if skip_fs.contains(fs)
                || mount.starts_with("/boot")
                || mount.starts_with("/sys")
                || mount.starts_with("/proc")
                || mount.starts_with("/run")
                || mount.starts_with("/dev")
                || !seen.insert(mount.clone())
            {
                continue;
            }
            let (free, total) = space(Path::new(&mount));
            if total < 1 << 30 {
                continue;
            }
            v.push(DiskView {
                name: mount.clone(),
                mount,
                free,
                total,
            });
        }
        if cfg!(target_os = "macos") || v.is_empty() {
            let (free, total) = space(Path::new("/"));
            v.push(DiskView {
                name: "/".into(),
                mount: "/".into(),
                free,
                total,
            });
            if let Ok(r) = std::fs::read_dir("/Volumes") {
                for e in r.flatten() {
                    let mount = e.path().display().to_string();
                    let (free, total) = space(&e.path());
                    if total >= 1 << 30 {
                        v.push(DiskView {
                            name: e.file_name().to_string_lossy().into_owned(),
                            mount,
                            free,
                            total,
                        });
                    }
                }
            }
        }
        // A QNAP's volumes: `/share/<name>` links to `/share/CACHEDEV1_DATA`…
        if let Ok(r) = std::fs::read_dir("/share") {
            for e in r.flatten() {
                if let Ok(t) = std::fs::read_link(e.path()) {
                    let target = Path::new("/share").join(t).display().to_string();
                    if let Some(d) = v.iter_mut().find(|d| d.mount == target) {
                        d.name = e.file_name().to_string_lossy().into_owned();
                    }
                }
            }
        }
    }
    v
}

/// `POST /v1/storage/folders`: a folder made, renamed (its name only) or removed (when empty).
pub async fn change_folder(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(c): Json<FolderChange>,
) -> Result<Json<Folders>, ApiErr> {
    super_only(&app, &caller)?;
    let path = PathBuf::from(c.path.trim());
    if !path.is_absolute() {
        return Err(ApiErr::bad("Choose a full folder path on the server"));
    }
    let parent = path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| ApiErr::bad("A disk itself cannot change"))?;
    let r = if c.remove {
        std::fs::remove_dir(&path)
    } else if let Some(name) = c.rename_to.as_deref().map(str::trim) {
        if name.is_empty() || name.contains(['/', '\\']) {
            return Err(ApiErr::bad("A name, without / or \\"));
        }
        std::fs::rename(&path, parent.join(name))
    } else {
        std::fs::create_dir(&path)
    };
    r.map_err(|e| ApiErr::bad(&e.to_string()))?;
    let at = parent.display().to_string();
    let l = tokio::task::spawn_blocking(move || list(&at))
        .await
        .map_err(|e| ApiErr::bad(&e.to_string()))?;
    l.map(Json).map_err(|e| ApiErr::bad(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pointer_leads_to_the_new_folder_and_the_old_one_is_emptied() {
        let d = tempfile::tempdir().unwrap();
        let (old, new) = (d.path().join("old"), d.path().join("new"));
        std::fs::create_dir_all(old.join("backups")).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(old.join(DB_FILE), b"old").unwrap();
        std::fs::write(old.join("backups").join("server-x.db"), b"b").unwrap();
        // No server there yet: the pointer is not followed.
        write(
            &old,
            &Pointer {
                to: new.clone(),
                at: 1,
                left: vec![DB_FILE.into(), "backups".into()],
            },
        )
        .unwrap();
        assert_eq!(follow(&old), old);
        std::fs::write(new.join(DB_FILE), b"new").unwrap();
        assert_eq!(follow(&old), new);
        tidy(&old);
        assert!(!old.join(DB_FILE).exists() && !old.join("backups").exists());
        assert!(old.join(POINTER).exists());
        assert!(read(&old).unwrap().left.is_empty());
        assert_eq!(follow(&old), new);
    }

    #[test]
    fn the_target_is_empty_and_apart() {
        let d = tempfile::tempdir().unwrap();
        let from = d.path().join("data");
        std::fs::create_dir_all(&from).unwrap();
        assert!(check_target(&from, &from.join("inside")).is_err());
        assert!(check_target(&from, d.path()).is_err());
        assert!(check_target(&from, Path::new("relative")).is_err());
        let full = d.path().join("full");
        std::fs::create_dir_all(&full).unwrap();
        std::fs::write(full.join("x"), b"x").unwrap();
        assert!(check_target(&from, &full).is_err());
        assert!(check_target(&from, &d.path().join("new")).is_ok());
    }

    #[test]
    fn windows_long_paths_are_shown_plainly() {
        assert_eq!(
            shown(Path::new(r"\\?\E:\DATA\BDD Cleis")),
            r"E:\DATA\BDD Cleis"
        );
        assert_eq!(shown(Path::new(r"\\?\UNC\nas\share")), r"\\nas\share");
    }
}
