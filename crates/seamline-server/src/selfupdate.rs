//! The server updated by itself (mockup 60a, D-197): a Super Admin asks for a version; the
//! server reads that release on GitHub, checks the server archive against `SHA256SUMS`, takes
//! out the file meant for this machine, puts it in its own place and starts again.
//!
//! - QNAP: the package (`qnap/SeamlineServer_<v>_<arch>.qpkg`) is installed the way App Center
//!   does, in a process of its own (it stops this server and starts the new one).
//! - Linux, macOS: the program is replaced (written beside, then renamed over) and run again in
//!   this process (`exec`), with the same arguments.
//! - Windows: the running program renamed aside, the new one put in its place, the service
//!   restarted by a process of its own.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Where GitHub's API and downloads are read (a test serves its own).
pub const GITHUB_API: &str = "https://api.github.com/repos/matv-studio/Seamline";

/// What the update is doing, read by `GET /v1/server-update`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Status {
    /// `idle`, `downloading`, `restarting` or `failed`.
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// What the update did, line by line (mockup 67b, 08/12/2026): the steps, then the
    /// installer's own output. An older server sends none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log: Vec<String>,
}

pub static STATUS: Mutex<Option<Status>> = Mutex::new(None);

/// Another place to read GitHub from (tests: never the network).
static API: Mutex<Option<String>> = Mutex::new(None);

pub fn set_api(url: Option<String>) {
    if let Ok(mut a) = API.lock() {
        *a = url;
    }
}

pub fn api() -> String {
    API.lock()
        .ok()
        .and_then(|a| a.clone())
        .unwrap_or_else(|| GITHUB_API.to_owned())
}

pub fn status() -> Status {
    STATUS
        .lock()
        .ok()
        .and_then(|s| s.clone())
        .unwrap_or(Status {
            state: "idle".into(),
            ..Default::default()
        })
}

fn set(state: &str, version: &str, error: Option<String>) {
    if let Ok(mut s) = STATUS.lock() {
        let log = s.take().map(|x| x.log).unwrap_or_default();
        *s = Some(Status {
            state: state.into(),
            version: version.into(),
            error,
            log,
        });
    }
}

/// The time of day (UTC) a log line starts with.
fn clock() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let d = t % 86_400;
    format!("{:02}:{:02}:{:02}", d / 3600, d % 3600 / 60, d % 60)
}

/// A line of the update's log (at most 400 kept).
pub fn note(line: &str) {
    if let Ok(mut s) = STATUS.lock() {
        let st = s.get_or_insert_with(|| Status {
            state: "idle".into(),
            ..Default::default()
        });
        st.log.push(format!("{}  {}", clock(), line.trim_end()));
        let n = st.log.len();
        if n > 400 {
            st.log.drain(..n - 400);
        }
    }
}

/// The folder of the archive this machine's file is in, and the file.
pub fn entry_for(os: &str, arch: &str, qnap: bool) -> Result<String, String> {
    let qarch = match arch {
        "x86_64" => "x86_64",
        "aarch64" => "arm_64",
        other => return Err(format!("No Seamline Server for this processor ({other})")),
    };
    Ok(match (os, qnap) {
        ("linux", true) => format!("qnap/_{qarch}.qpkg"),
        ("linux", false) if arch == "x86_64" => "linux-x64/seamline-server".into(),
        ("linux", false) => "linux-arm64/seamline-server".into(),
        ("macos", _) if arch == "x86_64" => "macos-x64/seamline-server".into(),
        ("macos", _) => "macos-arm64/seamline-server".into(),
        ("windows", _) if arch == "x86_64" => "windows-x64/seamline-server.exe".into(),
        _ => return Err(format!("No Seamline Server for {os} on {arch}")),
    })
}

/// The line of `name` in `SHA256SUMS` (`<hex>  <name>`).
pub fn sum_of(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (h, n) = l.trim().split_once(char::is_whitespace)?;
        (n.trim().trim_start_matches('*') == name).then(|| h.to_lowercase())
    })
}

/// The file of the archive that ends as `wanted` says (its first folder is the archive's name;
/// a QNAP package ends with `_<arch>.qpkg`).
pub fn find_in_zip(bytes: &[u8], wanted: &str) -> Result<Vec<u8>, String> {
    named_in_zip(bytes, wanted).map(|(_, b)| b)
}

/// The same, with the file's place in the archive (`qnap/SeamlineServer_0.4.6_x86_64.qpkg`): the
/// log names the file taken out, not the pattern looked for (14/12/2026: `qnap/_x86_64.qpkg`).
pub fn named_in_zip(bytes: &[u8], wanted: &str) -> Result<(String, Vec<u8>), String> {
    use std::io::Read;
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let (dir, end) = wanted.split_once('/').unwrap_or(("", wanted));
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(|e| e.to_string())?;
        let name = f.name().map_err(|e| e.to_string())?.into_owned();
        let mut parts = name.splitn(2, '/');
        let _top = parts.next();
        let rest = parts.next().unwrap_or_default();
        let ok = match rest.split_once('/') {
            Some((d, file)) => {
                d == dir && (file == end || (end.starts_with('_') && file.ends_with(end)))
            }
            None => false,
        };
        if ok {
            let mut out = Vec::new();
            f.read_to_end(&mut out).map_err(|e| e.to_string())?;
            return Ok((rest.to_owned(), out));
        }
    }
    Err(format!("{wanted} is not in the server archive"))
}

/// 10/12/2026: no longer 300 s for the whole archive (a NAS at < 90 KB/s failed with "timeout:
/// global"); a connection that stops answering is what fails now, and a slow one goes on.
fn agent() -> ureq::Agent {
    use std::time::Duration;
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .timeout_global(Some(Duration::from_secs(3600)))
        .build()
        .into()
}

fn get(url: &str) -> Result<Vec<u8>, String> {
    get_noting(url, false)
}

/// The body of `url`; with `progress`, a line every 5 MB (and its speed) in the update's log.
fn get_noting(url: &str, progress: bool) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut r = agent()
        .get(url)
        .header(
            "User-Agent",
            concat!("seamline-server/", env!("CARGO_PKG_VERSION")),
        )
        .header("Accept", "application/octet-stream, application/json")
        .call()
        .map_err(|e| format!("GitHub: {e}"))?;
    let total = r
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let mut reader = r.body_mut().with_config().limit(200 * 1024 * 1024).reader();
    let began = std::time::Instant::now();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut next = 5 * 1_048_576;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("GitHub: {e} after {:.1} MB", out.len() as f64 / 1_048_576.))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if progress && out.len() >= next {
            next += 5 * 1_048_576;
            let secs = began.elapsed().as_secs_f64().max(0.001);
            note(&match total {
                Some(t) => format!(
                    "{:.0} / {:.0} MB · {:.0} KB/s",
                    out.len() as f64 / 1_048_576.,
                    t as f64 / 1_048_576.,
                    out.len() as f64 / 1024. / secs
                ),
                None => format!(
                    "{:.0} MB · {:.0} KB/s",
                    out.len() as f64 / 1_048_576.,
                    out.len() as f64 / 1024. / secs
                ),
            });
        }
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
struct Release {
    assets: Vec<Asset>,
}
#[derive(serde::Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// Downloads `version`, checks it, puts it in place. Returns what restarts the server.
pub fn fetch_and_stage(api: &str, version: &str) -> Result<Restart, String> {
    let tag = format!("v{}", version.trim_start_matches('v'));
    note(&format!(
        "{} → {}, read on GitHub",
        env!("CARGO_PKG_VERSION"),
        tag
    ));
    let rel: Release = serde_json::from_slice(&get(&format!("{api}/releases/tags/{tag}"))?)
        .map_err(|_| format!("No published version {tag} on GitHub"))?;
    let url = |pick: &dyn Fn(&str) -> bool| {
        rel.assets
            .iter()
            .find(|a| pick(&a.name))
            .map(|a| (a.name.clone(), a.browser_download_url.clone()))
    };
    let (_, sums_url) = url(&|n| n == "SHA256SUMS").ok_or("SHA256SUMS missing")?;
    let (zip_name, zip_url) = url(&|n| n.starts_with("Seamline-Server-") && n.ends_with(".zip"))
        .ok_or("The server archive is missing from this version")?;
    let sums = String::from_utf8_lossy(&get(&sums_url)?).into_owned();
    note(&format!("downloading {zip_name}"));
    let bytes = get_noting(&zip_url, true)?;
    note(&format!(
        "{zip_name} · {:.1} MB",
        bytes.len() as f64 / 1_048_576.
    ));
    let want = sum_of(&sums, &zip_name).ok_or("The archive is not in SHA256SUMS")?;
    stage_archive(&bytes, &want)
}

/// S-10 (17/12/2026): the archive brought by an administrator's app, when this server cannot
/// reach GitHub (a NAS without a way out: « GitHub: timeout: connect »). The app read the
/// archive and its `SHA256SUMS` line on GitHub itself; the server checks the archive against
/// that line, then installs it as if it had downloaded it.
pub fn given_and_stage(
    version: &str,
    name: &str,
    sum: &str,
    bytes: &[u8],
) -> Result<Restart, String> {
    note(&format!(
        "{} → v{}, archive brought by the app",
        env!("CARGO_PKG_VERSION"),
        version.trim_start_matches('v')
    ));
    if !name.starts_with("Seamline-Server-") || !name.ends_with(".zip") {
        return Err("Not a server archive".into());
    }
    note(&format!(
        "{name} · {:.1} MB",
        bytes.len() as f64 / 1_048_576.
    ));
    stage_archive(bytes, &sum.trim().to_lowercase())
}

/// The archive checked against its `SHA256SUMS` line (`want`), this machine's file taken out
/// and put in place.
fn stage_archive(bytes: &[u8], want: &str) -> Result<Restart, String> {
    if seamline_crypto::hex(&seamline_crypto::sha256(bytes)) != want {
        return Err("The archive does not match SHA256SUMS: not installed".into());
    }
    note("matches SHA256SUMS");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let qnap = exe.to_string_lossy().contains("/.qpkg/");
    let entry = entry_for(std::env::consts::OS, std::env::consts::ARCH, qnap)?;
    let (name, file) = named_in_zip(bytes, &entry)?;
    note(&format!("{name} taken out"));
    let r = stage(&exe, &file, qnap)?;
    note(match r {
        Restart::Package(_) => "the QNAP package installs (it stops this server)",
        Restart::Exec(_) => "program replaced, starting again",
        Restart::Service => "program replaced, the service starts again",
    });
    Ok(r)
}

/// How the new version starts.
pub enum Restart {
    /// QNAP: a package installed by a process of its own.
    Package(PathBuf),
    /// The program replaced: run again.
    Exec(PathBuf),
    /// Windows: the service restarted by a process of its own.
    Service,
}

fn stage(exe: &Path, file: &[u8], qnap: bool) -> Result<Restart, String> {
    let dir = exe.parent().ok_or("No folder")?;
    if qnap {
        let tmp = std::env::temp_dir().join("seamline-update");
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        let pkg = tmp.join("SeamlineServer.qpkg");
        std::fs::write(&pkg, file).map_err(|e| e.to_string())?;
        return Ok(Restart::Package(pkg));
    }
    let new = dir.join(".seamline-server.new");
    std::fs::write(&new, file).map_err(|e| {
        format!("The server cannot write beside its program ({e}): update it over SSH")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        std::fs::rename(&new, exe).map_err(|e| e.to_string())?;
        Ok(Restart::Exec(exe.to_path_buf()))
    }
    #[cfg(windows)]
    {
        let old = exe.with_extension("old.exe");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(exe, &old).map_err(|e| e.to_string())?;
        std::fs::rename(&new, exe).map_err(|e| e.to_string())?;
        Ok(Restart::Service)
    }
}

/// Starts the new version (this process ends, or is replaced).
pub fn restart(r: Restart) {
    match r {
        Restart::Package(pkg) => {
            // The installer's output, then its exit code, in a log read back here: an installer
            // that ends while this server still runs did not restart it (08/12/2026: the app
            // waited forever on "restarting").
            let log = pkg.with_extension("log");
            let _ = std::fs::remove_file(&log);
            let script = pkg.with_extension("sh");
            let body = format!(
                "sleep 2\nsh '{}' > '{}' 2>&1\necho \"SEAMLINE-EXIT $?\" >> '{}'\n",
                pkg.display(),
                log.display(),
                log.display()
            );
            let spawned = std::fs::write(&script, body).and_then(|()| {
                std::process::Command::new("sh")
                    .arg("-c")
                    .arg(format!("nohup sh '{}' >/dev/null 2>&1 &", script.display()))
                    .spawn()
            });
            if let Err(e) = spawned {
                note(&format!("the installer did not start: {e}"));
                set_failed(&format!("The installer did not start: {e}"));
                return;
            }
            follow_installer(&log);
        }
        Restart::Exec(exe) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                let args: Vec<String> = std::env::args().skip(1).collect();
                let e = std::process::Command::new(exe).args(args).exec();
                eprintln!("seamline-server: could not start the new version: {e}");
                note(&format!("could not start the new version: {e}"));
                set_failed(&format!("The new version did not start: {e}"));
            }
            #[cfg(not(unix))]
            let _ = exe;
        }
        Restart::Service => {
            let _ = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-Command",
                    "Start-Sleep 2; Restart-Service SeamlineServer",
                ])
                .spawn();
            // Still here a minute later: the service did not restart.
            std::thread::sleep(std::time::Duration::from_secs(60));
            note("the service did not restart");
            set_failed("The service did not restart: start SeamlineServer again on the server");
        }
    }
}

fn set_failed(why: &str) {
    let v = status().version;
    set("failed", &v, Some(why.to_owned()));
}

/// Reads the QNAP installer's log as it grows, into the update's log, until it ends. Ended
/// while this server still runs: the update failed, said with the installer's last words.
fn follow_installer(log: &Path) {
    let mut seen = 0usize;
    let mut last = String::new();
    // Ten minutes at most: a package that never ends is reported too.
    for _ in 0..600 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let text = std::fs::read_to_string(log).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for l in lines.iter().skip(seen) {
            if let Some(code) = l.strip_prefix("SEAMLINE-EXIT ") {
                // The installer stops this server when it works: give it a moment.
                std::thread::sleep(std::time::Duration::from_secs(5));
                note(&format!("[installer] exit {code}"));
                let why = if last.is_empty() {
                    format!("The installer ended (exit {code}) without restarting the server")
                } else {
                    format!("The installer ended (exit {code}): {last}")
                };
                note("the server kept its version");
                set_failed(&why);
                return;
            }
            if !l.trim().is_empty() {
                last = l.trim().to_owned();
                note(&format!("[installer] {}", l.trim()));
            }
        }
        seen = lines.len();
    }
    note("the installer did not end within 10 minutes");
    set_failed("The installer did not end within 10 minutes");
}

/// The whole update, in the background: what it does is kept in `STATUS`.
/// The same as [`start`], the archive given (S-10).
pub fn start_given(version: String, name: String, sum: String, bytes: Vec<u8>) {
    if let Ok(mut s) = STATUS.lock() {
        *s = None;
    }
    set("downloading", &version, None);
    std::thread::spawn(
        move || match given_and_stage(&version, &name, &sum, &bytes) {
            Ok(r) => {
                set("restarting", &version, None);
                std::thread::sleep(std::time::Duration::from_secs(2));
                restart(r);
            }
            Err(e) => {
                note(&e);
                set("failed", &version, Some(e))
            }
        },
    );
}

pub fn start(version: String, api: String) {
    if let Ok(mut s) = STATUS.lock() {
        *s = None;
    }
    set("downloading", &version, None);
    std::thread::spawn(move || match fetch_and_stage(&api, &version) {
        Ok(r) => {
            set("restarting", &version, None);
            // The app's request answered and the status read once more.
            std::thread::sleep(std::time::Duration::from_secs(2));
            restart(r);
        }
        Err(e) => {
            note(&e);
            set("failed", &version, Some(e))
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S-10: an archive brought by the app is checked against the sum it came with.
    #[test]
    fn archive_given_is_checked() {
        let e = given_and_stage("0.5.3", "notes.txt", &"0".repeat(64), b"x")
            .err()
            .unwrap();
        assert_eq!(e, "Not a server archive");
        let e = given_and_stage(
            "0.5.3",
            "Seamline-Server-0.5.3-abc1234.zip",
            &"0".repeat(64),
            b"not the archive",
        )
        .err()
        .unwrap();
        assert!(e.contains("does not match SHA256SUMS"), "{e}");
    }

    /// 08/12/2026: an installer that ends while the server still runs is an update that
    /// failed, said with its last words; its lines are in the update's log.
    #[test]
    fn installer_that_ends_is_a_failure() {
        let log =
            std::env::temp_dir().join(format!("seamline-installer-{}.log", std::process::id()));
        std::fs::write(
            &log,
            "Extracting\nNeed root to install the package\nSEAMLINE-EXIT 1\n",
        )
        .unwrap();
        set("restarting", "9.9.9", None);
        follow_installer(&log);
        let st = status();
        assert_eq!(st.state, "failed");
        assert!(st.error.unwrap().contains("Need root"));
        assert!(st.log.iter().any(|l| l.ends_with("[installer] Extracting")));
        assert!(st.log.iter().any(|l| l.ends_with("[installer] exit 1")));
        let _ = std::fs::remove_file(&log);
    }

    #[test]
    fn files_by_machine_and_sums() {
        assert_eq!(
            entry_for("linux", "x86_64", false).unwrap(),
            "linux-x64/seamline-server"
        );
        assert_eq!(
            entry_for("linux", "aarch64", true).unwrap(),
            "qnap/_arm_64.qpkg"
        );
        assert_eq!(
            entry_for("macos", "aarch64", false).unwrap(),
            "macos-arm64/seamline-server"
        );
        assert_eq!(
            entry_for("windows", "x86_64", false).unwrap(),
            "windows-x64/seamline-server.exe"
        );
        assert!(entry_for("linux", "arm", false).is_err());
        let sums =
            "ABC123  Seamline-Server-0.3.8-1234.zip\ndef  Cleis-0.3.8-windows-x64-setup.exe\n";
        assert_eq!(
            sum_of(sums, "Seamline-Server-0.3.8-1234.zip").as_deref(),
            Some("abc123")
        );
        assert_eq!(sum_of(sums, "nothing"), None);
    }

    #[test]
    fn file_found_in_the_archive() {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o: zip::write::SimpleFileOptions = Default::default();
            for (n, b) in [
                (
                    "Seamline-Server-0.3.8-1/linux-x64/seamline-server",
                    b"x64".as_slice(),
                ),
                (
                    "Seamline-Server-0.3.8-1/qnap/SeamlineServer_0.3.8_x86_64.qpkg",
                    b"qpkg",
                ),
                (
                    "Seamline-Server-0.3.8-1/qnap/SeamlineServer_0.3.8_arm_64.qpkg",
                    b"qpkg-arm",
                ),
            ] {
                z.start_file(n, o).unwrap();
                z.write_all(b).unwrap();
            }
            z.finish().unwrap();
        }
        let bytes = buf.into_inner();
        assert_eq!(
            find_in_zip(&bytes, "linux-x64/seamline-server").unwrap(),
            b"x64"
        );
        assert_eq!(
            find_in_zip(&bytes, "qnap/_arm_64.qpkg").unwrap(),
            b"qpkg-arm"
        );
        assert!(find_in_zip(&bytes, "macos-arm64/seamline-server").is_err());
        assert_eq!(
            named_in_zip(&bytes, "qnap/_arm_64.qpkg").unwrap().0,
            "qnap/SeamlineServer_0.3.8_arm_64.qpkg"
        );
    }
}
