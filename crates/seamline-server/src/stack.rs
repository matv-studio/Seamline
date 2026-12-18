//! 0.5.6 (Cleis D-303, S-15): the organization's Stack kept by its server as files, in the
//! `Stack` folder of its data folder: the folders set to Readable, as pages in Markdown, tables
//! in CSV and files as they are. The members' apps write what their Library holds there (in
//! clear over TLS: Readable folders are not end-to-end encrypted, the user's choice in D-300)
//! and take back what was changed in the folder on the server's machine; Encrypted folders
//! never come here.
//!
//! `.seamline/written.json` keeps the SHA-256 each file had when an app last wrote it: a file
//! whose content differs was changed on the server's machine.

use crate::api::Caller;
use crate::{ApiErr, App, STACK_DIR};
use axum::Json;
use axum::extract::State as Ax;
use seamline_crypto::{hex, sha256};
use seamline_proto::org::{
    Perm, StackEntry, StackFile, StackGet, StackIndex, StackPut, StackRemove,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// What the server keeps beside the files (hidden: never listed nor counted).
const INNER: &str = ".seamline";

type Res<T> = Result<Json<T>, ApiErr>;

fn root(app: &App) -> PathBuf {
    app.dir.join(STACK_DIR)
}

/// A path given by an app: `/`-separated, each part a plain name (no `..`, no drive, no hidden
/// name, no backslash), at most 1024 bytes.
pub fn checked(path: &str) -> Result<PathBuf, ApiErr> {
    if path.is_empty() || path.len() > 1024 {
        return Err(ApiErr::bad("Bad path."));
    }
    let mut out = PathBuf::new();
    for part in path.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.starts_with('.')
            || part.contains(['\\', ':', '\0'])
        {
            return Err(ApiErr::bad("Bad path."));
        }
        out.push(part);
    }
    Ok(out)
}

fn written_path(root: &Path) -> PathBuf {
    root.join(INNER).join("written.json")
}

fn read_written(root: &Path) -> BTreeMap<String, String> {
    std::fs::read(written_path(root))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_written(root: &Path, w: &BTreeMap<String, String>) -> Result<(), ApiErr> {
    let p = written_path(root);
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| ApiErr::bad(&e.to_string()))?;
    }
    let tmp = p.with_extension("json.part");
    std::fs::write(&tmp, serde_json::to_vec(w).unwrap_or_default())
        .and_then(|()| std::fs::rename(&tmp, &p))
        .map_err(|e| ApiErr::bad(&e.to_string()))
}

/// One lock for the folder's bookkeeping (requests of several apps at once).
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The SHA-256 of a file, read again only when its size or date changed.
fn hash_of(path: &Path) -> Option<(String, u64)> {
    type Seen = HashMap<PathBuf, (u64, std::time::SystemTime, String)>;
    static SEEN: OnceLock<Mutex<Seen>> = OnceLock::new();
    let m = std::fs::metadata(path).ok()?;
    let (len, when) = (m.len(), m.modified().ok()?);
    let mut seen = SEEN
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some((l, w, h)) = seen.get(path)
        && *l == len
        && *w == when
    {
        return Some((h.clone(), len));
    }
    let h = hex(&sha256(&std::fs::read(path).ok()?));
    seen.insert(path.to_path_buf(), (len, when, h.clone()));
    Some((h, len))
}

/// Every file under the folder (hidden ones left out), its path with `/`.
fn files_under(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = vec![];
    let mut todo = vec![(String::new(), root.to_path_buf())];
    while let Some((rel, d)) = todo.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let r = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push((r, e.path())),
                Ok(t) if t.is_file() => out.push((r, e.path())),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

pub fn index_of(root: &Path) -> StackIndex {
    let written = read_written(root);
    StackIndex {
        files: files_under(root)
            .into_iter()
            .filter_map(|(path, full)| {
                let (hash, size) = hash_of(&full)?;
                Some(StackEntry {
                    written: written.get(&path).cloned(),
                    path,
                    hash,
                    size,
                })
            })
            .collect(),
    }
}

/// Empty folders left by a removal, up to the Stack folder.
fn tidy(root: &Path, mut d: Option<&Path>) {
    while let Some(p) = d {
        if p == root || !p.starts_with(root) || std::fs::remove_dir(p).is_err() {
            return;
        }
        d = p.parent();
    }
}

pub fn put(root: &Path, q: &StackPut) -> Result<String, ApiErr> {
    let rel = checked(&q.path)?;
    let _g = lock();
    let full = root.join(&rel);
    // Changed on the server's machine and not taken back yet: never written over.
    if let Ok(b) = std::fs::read(&full)
        && read_written(root).get(&q.path) != Some(&hex(&sha256(&b)))
    {
        return Err(ApiErr::bad("Changed on the server's machine."));
    }
    if let Some(d) = full.parent() {
        std::fs::create_dir_all(d).map_err(|e| ApiErr::bad(&e.to_string()))?;
    }
    let name = full
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = full.with_file_name(format!(".{name}.seamline-part"));
    std::fs::write(&tmp, &q.data)
        .and_then(|()| std::fs::rename(&tmp, &full))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            ApiErr::bad(&e.to_string())
        })?;
    let hash = hex(&sha256(&q.data));
    let mut w = read_written(root);
    w.insert(q.path.clone(), hash.clone());
    write_written(root, &w)?;
    Ok(hash)
}

pub fn get(root: &Path, q: &StackGet) -> Result<StackFile, ApiErr> {
    let rel = checked(&q.path)?;
    let _g = lock();
    let full = root.join(&rel);
    let data = std::fs::read(&full).map_err(|_| ApiErr::not_found("No such file."))?;
    let hash = hex(&sha256(&data));
    let mut taken = false;
    if q.take {
        let mut w = read_written(root);
        if w.get(&q.path) != Some(&hash) {
            w.insert(q.path.clone(), hash.clone());
            write_written(root, &w)?;
            taken = true;
        }
    }
    Ok(StackFile {
        path: q.path.clone(),
        hash,
        data,
        taken,
    })
}

pub fn remove(root: &Path, q: &StackRemove) -> Result<bool, ApiErr> {
    let rel = checked(&q.path)?;
    let _g = lock();
    let full = root.join(&rel);
    let mut w = read_written(root);
    let gone = match std::fs::read(&full) {
        Ok(b) if hex(&sha256(&b)) == q.hash => {
            std::fs::remove_file(&full).map_err(|e| ApiErr::bad(&e.to_string()))?;
            tidy(root, full.parent());
            true
        }
        // Changed since: it stays (taken back by an app first).
        Ok(_) => return Ok(false),
        Err(_) => true,
    };
    if w.remove(&q.path).is_some() {
        write_written(root, &w)?;
    }
    Ok(gone)
}

pub async fn index(Ax(app): Ax<Arc<App>>, caller: Caller) -> Res<StackIndex> {
    caller.can(Perm::Fill)?;
    Ok(Json(index_of(&root(&app))))
}

pub async fn put_file(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(q): Json<StackPut>,
) -> Res<StackEntry> {
    caller.can(Perm::Edit)?;
    let hash = put(&root(&app), &q)?;
    Ok(Json(StackEntry {
        path: q.path,
        size: q.data.len() as u64,
        written: Some(hash.clone()),
        hash,
    }))
}

pub async fn get_file(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(q): Json<StackGet>,
) -> Res<StackFile> {
    if q.take {
        caller.can(Perm::Edit)?;
    } else {
        caller.can(Perm::Fill)?;
    }
    Ok(Json(get(&root(&app), &q)?))
}

pub async fn remove_file(
    Ax(app): Ax<Arc<App>>,
    caller: Caller,
    Json(q): Json<StackRemove>,
) -> Res<bool> {
    caller.can(Perm::Edit)?;
    Ok(Json(remove(&root(&app), &q)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_in_the_folder() {
        for bad in [
            "", "../x", "a/../b", "/a", "a//b", ".hidden", "a\\b", "C:x", "a/.x",
        ] {
            assert!(checked(bad).is_err(), "{bad}");
        }
        assert!(checked("Projets/Brief.md").is_ok());
    }

    #[test]
    fn written_taken_and_removed() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join(STACK_DIR);
        let h = put(
            &root,
            &StackPut {
                path: "Projets/Brief.md".into(),
                data: b"# Brief".to_vec(),
            },
        )
        .unwrap();
        let i = index_of(&root);
        assert_eq!(i.files.len(), 1, "the bookkeeping is not listed");
        assert_eq!(i.files[0].written.as_deref(), Some(h.as_str()));
        assert_eq!(i.files[0].hash, h);
        // Changed on the server's machine: seen, taken once.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(root.join("Projets/Brief.md"), "# Brief, changed").unwrap();
        let i = index_of(&root);
        assert_ne!(
            i.files[0].written.as_deref(),
            Some(i.files[0].hash.as_str())
        );
        let over = StackPut {
            path: "Projets/Brief.md".into(),
            data: b"# Brief, from an app".to_vec(),
        };
        assert!(
            put(&root, &over).is_err(),
            "never written over before taken"
        );
        let q = StackGet {
            path: "Projets/Brief.md".into(),
            take: true,
        };
        let f = get(&root, &q).unwrap();
        assert!(f.taken);
        assert!(!get(&root, &q).unwrap().taken, "taken by one app only");
        // Removed only as it is now; its empty folder goes too.
        let stale = StackRemove {
            path: "Projets/Brief.md".into(),
            hash: h,
        };
        assert!(!remove(&root, &stale).unwrap());
        let now = StackRemove {
            path: "Projets/Brief.md".into(),
            hash: f.hash,
        };
        assert!(remove(&root, &now).unwrap());
        assert!(!root.join("Projets").exists());
        assert!(index_of(&root).files.is_empty());
    }
}
