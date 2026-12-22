//! `seamline-server`: the organization server (D-32, D-63). One binary for Linux, Windows and macOS,
//! or a container; any network (VPN address, local network, Internet): the apps trust it by its
//! pinned certificate, not by its name.
//!
//! ```text
//! seamline-server init      --data DIR --org NAME [--listen ADDR:PORT]... [--host NAME]...
//! seamline-server run       --data DIR [--listen ADDR:PORT]...       serve (addresses from seamline-server.toml)
//! seamline-server org-add   --data DIR --id NAME --org TITLE           host one more organization (S-08)
//! seamline-server install   --data DIR [--print]                       run at start-up as a system service
//! seamline-server uninstall
//! seamline-server invite    --data DIR --email E [--name N] [--role ROLE]
//! seamline-server backup    --data DIR [--to DIR]                      copy the server file now
//! seamline-server restore   --data DIR FILE                           put a copy back (server stopped)
//! seamline-server rotate    --data DIR --finish                        switch to the announced certificate now
//! seamline-server status    --data DIR
//! ```

use seamline_server::config::Config;
use seamline_server::{App, ServerError, db, finish_rotation};
use std::path::{Path, PathBuf};

struct Args {
    cmd: String,
    data: PathBuf,
    org: String,
    hosts: Vec<String>,
    listen: Vec<String>,
    email: String,
    name: String,
    role: String,
    to: Option<PathBuf>,
    file: Option<PathBuf>,
    finish: bool,
    print: bool,
    id: String,
}

fn default_data() -> PathBuf {
    // S-02: CLEIS_DATA and the folders of the server when it was part of Cleis still work.
    for var in ["SEAMLINE_DATA", "CLEIS_DATA"] {
        if let Ok(d) = std::env::var(var) {
            return PathBuf::from(d);
        }
    }
    let place = |name: &str, unix: &str| {
        if cfg!(windows) {
            std::env::var("ProgramData")
                .map(|p| PathBuf::from(p).join(name))
                .unwrap_or_else(|_| PathBuf::from("data"))
        } else if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Application Support").join(name)
        } else {
            PathBuf::from(unix)
        }
    };
    let new = place("Seamline Server", "/var/lib/seamline-server");
    let old = place("Cleis Server", "/var/lib/cleis-server");
    if !new.join(seamline_server::DB_FILE).exists() && old.join(seamline_server::DB_FILE).exists() {
        old
    } else {
        new
    }
}

fn parse() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().unwrap_or_else(|| "help".into());
    let mut a = Args {
        cmd,
        data: default_data(),
        org: String::new(),
        hosts: vec![],
        listen: vec![],
        email: String::new(),
        name: String::new(),
        role: "member".into(),
        to: None,
        file: None,
        finish: false,
        print: false,
        id: String::new(),
    };
    while let Some(k) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{k} needs a value"));
        match k.as_str() {
            "--data" => a.data = PathBuf::from(val()?),
            "--org" => a.org = val()?,
            "--id" => a.id = val()?,
            "--host" => a.hosts.push(val()?),
            "--listen" => a.listen.push(val()?),
            "--email" => a.email = val()?,
            "--name" => {
                let v = val()?;
                if a.cmd == "init" {
                    a.hosts.push(v);
                } else {
                    a.name = v;
                }
            }
            "--role" => a.role = val()?,
            "--to" => a.to = Some(PathBuf::from(val()?)),
            "--finish" => a.finish = true,
            "--print" => a.print = true,
            f if !f.starts_with("--") && a.file.is_none() => a.file = Some(PathBuf::from(f)),
            _ => return Err(format!("unknown option {k}")),
        }
    }
    // 0.5.5 (Cleis D-300): a data folder moved from the app leaves a pointer in the old one
    // (the one the service names); what was copied is erased there once the new one is used.
    if a.cmd != "install" && a.cmd != "init" {
        let to = seamline_server::relocate::follow(&a.data);
        if to != a.data {
            if matches!(a.cmd.as_str(), "run" | "service") {
                seamline_server::relocate::tidy(&a.data);
            }
            a.data = to;
        }
    }
    Ok(a)
}

const HELP: &str = "Seamline server

  seamline-server init --data DIR --org NAME [--listen ADDR:PORT]... [--host NAME]...
  seamline-server run --data DIR [--listen ADDR:PORT]...
  seamline-server org-add --data DIR --id NAME --org TITLE
                   one more organization on this server, reached at <address>/o/NAME;
                   its own commands take --data DIR/orgs/NAME
  seamline-server install --data DIR [--print]     start with the system (systemd, launchd, Windows service)
  seamline-server uninstall
  seamline-server invite --data DIR --email EMAIL [--name NAME] [--role ROLE]
  seamline-server member-purge --data DIR --email EMAIL   (removed members only)
  seamline-server backup --data DIR [--to DIR]
  seamline-server restore --data DIR FILE
  seamline-server rotate --data DIR --finish
  seamline-server status --data DIR
  seamline-server unlock-pin --data DIR

The data folder holds server.db and seamline-server.toml (addresses, backups, e-mail, SMS,
Google / Microsoft sign-in). Default: SEAMLINE_DATA, else the system's usual place.";

fn main() {
    let args = match parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}\n\n{HELP}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run(a: Args) -> Result<(), ServerError> {
    match a.cmd.as_str() {
        "init" => {
            if a.org.trim().is_empty() {
                return Err(ServerError::Setup("--org NAME is required".into()));
            }
            let code = App::init(&a.data, a.org.trim(), &a.hosts)?;
            Config::write_default(&a.data, &a.listen)?;
            let app = App::open(&a.data)?;
            let cfg = Config::load(&a.data).map_err(ServerError::Setup)?;
            println!(
                "Seamline server for {} created in {}",
                a.org.trim(),
                a.data.display()
            );
            println!(
                "Certificate: {}",
                seamline_crypto::fingerprint_of_hash(&app.cert)
            );
            println!("Listens on: {}", cfg.listen.join(", "));
            println!("First administrator's invitation code (valid 7 days):\n\n    {code}\n");
            Ok(())
        }
        "run" => serve_blocking(&a.data, &a.listen, None),
        // S-08: one more organization on this server (a test company beside the real one).
        "org-add" => {
            if a.org.trim().is_empty() || a.id.is_empty() {
                return Err(ServerError::Setup(
                    "seamline-server org-add --data DIR --id NAME --org TITLE".into(),
                ));
            }
            let code = App::add_org(&a.data, &a.id, a.org.trim())?;
            println!(
                "{} hosted in {}; apps reach it at <server address>{}",
                a.org.trim(),
                a.data.join(seamline_server::ORGS_DIR).join(&a.id).display(),
                seamline_server::org_prefix(&a.id)
            );
            println!("Restart the server to serve it.");
            println!("First administrator's invitation code (valid 7 days):\n\n    {code}\n");
            Ok(())
        }
        "service" => windows::run_service(&a.data),
        "install" => install(&a.data, a.print),
        "uninstall" => uninstall(),
        "invite" => {
            let app = App::open(&a.data)?;
            if !a.email.contains('@') {
                return Err(ServerError::Setup("--email is required".into()));
            }
            let code = app.invite(&a.name, &a.email, &a.role)?;
            println!("Invitation for {} (valid 7 days):\n\n    {code}\n", a.email);
            Ok(())
        }
        // 21/12/2026: a member removed in the app, erased from the server (its keys, accesses,
        // codes); the activity log keeps its events. Members still in the organization are
        // never erased here.
        "member-purge" => {
            if !a.email.contains('@') {
                return Err(ServerError::Setup(
                    "seamline-server member-purge --data DIR --email EMAIL".into(),
                ));
            }
            let app = App::open(&a.data)?;
            let (gone, kept) = app.purge_member(&a.email)?;
            println!(
                "{gone} removed member(s) with {} erased from {}.",
                a.email,
                a.data.display()
            );
            if kept > 0 {
                println!(
                    "{kept} member(s) with this address still in the organization: remove them in the app first."
                );
            }
            Ok(())
        }
        "backup" => {
            let app = App::open(&a.data)?;
            let cfg = Config::load(&a.data).map_err(ServerError::Setup)?;
            let dir =
                a.to.or_else(|| cfg.backups_dir(&a.data))
                    .unwrap_or_else(|| a.data.join("backups"));
            let p = app.backup_to(&dir, cfg.backups.keep.max(1))?;
            println!("{}", p.display());
            Ok(())
        }
        "restore" => {
            let file = a.file.ok_or_else(|| {
                ServerError::Setup("which file? seamline-server restore --data DIR FILE".into())
            })?;
            restore(&a.data, &file)
        }
        "rotate" if a.finish => {
            let conn = db::open(&a.data.join(seamline_server::DB_FILE))?;
            match (
                db::meta_get(&conn, "next_cert")?,
                db::meta_get(&conn, "next_cert_key")?,
            ) {
                (Some(c), Some(k)) => {
                    finish_rotation(&conn, &c, &k)?;
                    println!(
                        "New certificate in use: {}",
                        seamline_crypto::fingerprint_of_hash(&seamline_crypto::sha256(&c))
                    );
                    Ok(())
                }
                _ => Err(ServerError::Setup(
                    "no rotation announced (Settings › Encryption › Rotate)".into(),
                )),
            }
        }
        // D-79: every member locked out by wrong PINs gets in again (the last admin included).
        "unlock-pin" => {
            let conn = db::open(&a.data.join(seamline_server::DB_FILE))?;
            let n = conn.execute("UPDATE members SET pin_fails = 0 WHERE pin_fails > 0", [])?;
            println!("{n} member(s) unlocked");
            Ok(())
        }
        "status" => {
            let app = App::open(&a.data)?;
            let cfg = Config::load(&a.data).map_err(ServerError::Setup)?;
            let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
            let n: i64 = conn.query_row(
                "SELECT count(*) FROM members WHERE revoked IS NULL",
                [],
                |r| r.get(0),
            )?;
            let r: i64 = conn.query_row("SELECT count(*) FROM records", [], |r| r.get(0))?;
            println!(
                "{} members · {} items · certificate {} · listens on {}",
                n,
                r,
                seamline_crypto::fingerprint_of_hash(&app.cert),
                cfg.listen.join(", ")
            );
            // Audit X-4: answers only if the server is reached (Docker's health check).
            let up = cfg.listen.iter().any(|l| {
                let port = l.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
                port.is_some_and(|p| {
                    std::net::TcpStream::connect_timeout(
                        &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                        std::time::Duration::from_secs(3),
                    )
                    .is_ok()
                })
            });
            if up {
                println!("running");
                Ok(())
            } else {
                Err(ServerError::Setup(
                    "not running: nothing answers on this computer".into(),
                ))
            }
        }
        _ => {
            println!("{HELP}");
            Ok(())
        }
    }
}

/// Serves until Ctrl+C (or `stop` resolves, for the Windows service).
fn serve_blocking(
    data: &Path,
    listen: &[String],
    stop: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), ServerError> {
    let cfg = Config::load(data).map_err(ServerError::Setup)?;
    let addrs = if listen.is_empty() {
        cfg.listen.clone()
    } else {
        listen.to_vec()
    };
    let app = App::open(data)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let mut listeners = vec![];
        for addr in &addrs {
            match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => listeners.push(l),
                // "[::]:8443" may already cover IPv4 on some systems ("0.0.0.0:8443" then fails).
                Err(e) if addrs.len() > 1 => eprintln!("{addr}: {e}"),
                Err(e) => return Err(ServerError::Setup(format!("{addr}: {e}"))),
            }
        }
        if listeners.is_empty() {
            return Err(ServerError::Setup("no address to listen on".into()));
        }
        let bound: Vec<String> = listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .map(|a| a.to_string())
            .collect();
        println!(
            "Seamline server listening on {} · certificate {}",
            bound.join(", "),
            seamline_crypto::fingerprint_of_hash(&app.cert)
        );
        let hosted = app.open_hosted()?;
        if let Some(dir) = cfg.backups_dir(data) {
            tokio::spawn(seamline_server::backup_loop(
                app.clone(),
                dir.clone(),
                cfg.backups.every_hours,
                cfg.backups.keep,
            ));
            // S-08: each hosted organization in a folder of its own beside the server's.
            for (name, h) in &hosted {
                tokio::spawn(seamline_server::backup_loop(
                    h.clone(),
                    dir.join(seamline_server::ORGS_DIR).join(name),
                    cfg.backups.every_hours,
                    cfg.backups.keep,
                ));
            }
        }
        for (name, _) in &hosted {
            println!("Hosts {name} at {}", seamline_server::org_prefix(name));
        }
        seamline_server::serve_with(app, hosted, listeners, async move {
            match stop {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        })
        .await
    })
}

/// Puts a copy made by `backup` (or the app's organization backup, opened) in place.
fn restore(data: &Path, file: &Path) -> Result<(), ServerError> {
    let other = rusqlite::Connection::open(file)?;
    let ok: String = other.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if ok != "ok" || db::meta_get(&other, "org_id")?.is_none() {
        return Err(ServerError::Setup("not a Seamline server file".into()));
    }
    drop(other);
    let path = data.join(seamline_server::DB_FILE);
    if path.exists() {
        let keep = data.join(format!("{}.before-restore", seamline_server::DB_FILE));
        std::fs::rename(&path, &keep)?;
        println!("Previous file kept as {}", keep.display());
    }
    for s in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(data.join(format!("{}{s}", seamline_server::DB_FILE)));
    }
    std::fs::create_dir_all(data)?;
    std::fs::copy(file, &path)?;
    // D-181: a copy taken to move the organization answers here, not "moved" again.
    {
        let conn = rusqlite::Connection::open(&path)?;
        db::meta_del(&conn, seamline_server::MOVED_TO)?;
        db::meta_set_json(&conn, seamline_server::HERE_SINCE, &seamline_proto::now())?;
        // S-19: numbers past any this organization gave since the copy was made, so that every
        // app reads it all again (the file before may be on another machine).
        db::configure(&conn)?;
        let from = db::seq(&conn)? + 1_000_000;
        db::restamp(&conn, from, &[], seamline_proto::now())?;
    }
    println!("Restored. Start the server again.");
    Ok(())
}

// ---------- System services ----------

fn data_abs(data: &Path) -> Result<PathBuf, ServerError> {
    std::fs::create_dir_all(data)?;
    Ok(std::fs::canonicalize(data)?)
}

/// systemd unit (Linux).
/// `user`: the owner of a data folder kept in a home (server hosted by the Cleis app), so the
/// files stay theirs.
pub fn systemd_unit(exe: &Path, data: &Path, user: Option<String>) -> String {
    let user = user.map_or(String::new(), |u| format!("User={u}\n"));
    format!(
        "[Unit]\n\
         Description=Seamline organization server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         {}ExecStart=\"{}\" run --data \"{}\"\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         ReadWritePaths=\"{}\"\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        user,
        exe.display(),
        data.display(),
        data.display()
    )
}

const SERVICE_USER: &str = "seamline-server";

/// Creates the `seamline-server` system account if needed and gives it the data folder.
fn service_account(data: &Path) -> Result<String, ServerError> {
    let exists = std::process::Command::new("id")
        .arg(SERVICE_USER)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !exists {
        sh(
            "useradd",
            &[
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                SERVICE_USER,
            ],
        )?;
    }
    let d = data.display().to_string();
    sh(
        "chown",
        &["-R", &format!("{SERVICE_USER}:{SERVICE_USER}"), &d],
    )?;
    Ok(SERVICE_USER.to_owned())
}

/// Owner of the data folder when it is not the administrator's.
fn data_owner(data: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(data)
            .ok()
            .map(|m| m.uid())
            .filter(|u| *u != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = data;
        None
    }
}

/// launchd daemon (macOS).
pub fn launchd_plist(exe: &Path, data: &Path) -> String {
    let esc = |p: &Path| {
        p.display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>Label</key><string>{LAUNCHD_LABEL}</string>\n\
         <key>ProgramArguments</key><array><string>{}</string><string>run</string><string>--data</string><string>{}</string></array>\n\
         <key>RunAtLoad</key><true/>\n\
         <key>KeepAlive</key><true/>\n\
         <key>StandardOutPath</key><string>{}/server.log</string>\n\
         <key>StandardErrorPath</key><string>{}/server.log</string>\n\
         </dict></plist>\n",
        esc(exe),
        esc(data),
        esc(data),
        esc(data)
    )
}

const LAUNCHD_LABEL: &str = "studio.matv.seamline-server";
const SYSTEMD_PATH: &str = "/etc/systemd/system/seamline-server.service";
const LAUNCHD_PATH: &str = "/Library/LaunchDaemons/studio.matv.seamline-server.plist";

fn sh(cmd: &str, args: &[&str]) -> Result<(), ServerError> {
    let st = std::process::Command::new(cmd).args(args).status()?;
    if st.success() {
        Ok(())
    } else {
        Err(ServerError::Setup(format!(
            "{cmd} {} failed",
            args.join(" ")
        )))
    }
}

fn install(data: &Path, print: bool) -> Result<(), ServerError> {
    let exe = std::env::current_exe()?;
    if !print {
        retire_old_service();
    }
    let data = data_abs(data)?;
    if !data.join(seamline_server::DB_FILE).exists() {
        return Err(ServerError::Setup(format!(
            "no Seamline server in {} (run `seamline-server init` first)",
            data.display()
        )));
    }
    if cfg!(windows) {
        if print {
            // Audit S-6: from a copy administrators alone can change.
            println!(
                "mkdir \"%ProgramFiles%\\Seamline Server\"\ncopy \"{}\" \"%ProgramFiles%\\Seamline Server\\seamline-server.exe\"\nsc.exe create SeamlineServer binPath= \"\\\"%ProgramFiles%\\Seamline Server\\seamline-server.exe\\\" service --data \\\"{}\\\"\" start= auto\nnetsh advfirewall firewall add rule name=\"Seamline server\" dir=in action=allow program=\"%ProgramFiles%\\Seamline Server\\seamline-server.exe\" enable=yes",
                exe.display(),
                data.display()
            );
            return Ok(());
        }
        return windows::install(&exe, &data);
    }
    let (path, text) = if cfg!(target_os = "macos") {
        (LAUNCHD_PATH, launchd_plist(&exe, &data))
    } else {
        // Audit X-9: never root. A folder owned by root goes to a system account of its own.
        let user = match data_owner(&data) {
            Some(uid) => uid.to_string(),
            None if print => SERVICE_USER.to_owned(),
            None => service_account(&data)?,
        };
        (SYSTEMD_PATH, systemd_unit(&exe, &data, Some(user)))
    };
    if print {
        println!("# {path}\n{text}");
        return Ok(());
    }
    if let Err(e) = std::fs::write(path, &text) {
        println!("# {path}\n{text}");
        return Err(ServerError::Setup(format!(
            "{path}: {e}. Run as administrator (sudo), or save the text above there yourself."
        )));
    }
    if cfg!(target_os = "macos") {
        sh("launchctl", &["bootstrap", "system", path])?;
    } else {
        sh("systemctl", &["daemon-reload"])?;
        sh("systemctl", &["enable", "--now", "seamline-server"])?;
    }
    println!("Installed: Seamline server starts with the system.");
    Ok(())
}

/// S-02: the service the server had when it was part of Cleis (`cleis-server`, `CleisServer`),
/// stopped and removed before the new one is installed, so the two never hold the same port.
fn retire_old_service() {
    if cfg!(windows) {
        let _ = sh("sc.exe", &["stop", "CleisServer"]);
        let _ = sh("sc.exe", &["delete", "CleisServer"]);
    } else if cfg!(target_os = "macos") {
        let _ = sh("launchctl", &["bootout", "system/studio.matv.cleis-server"]);
        let _ = std::fs::remove_file("/Library/LaunchDaemons/studio.matv.cleis-server.plist");
    } else if Path::new("/etc/systemd/system/cleis-server.service").exists() {
        let _ = sh("systemctl", &["disable", "--now", "cleis-server"]);
        let _ = std::fs::remove_file("/etc/systemd/system/cleis-server.service");
        let _ = sh("systemctl", &["daemon-reload"]);
    }
}

fn uninstall() -> Result<(), ServerError> {
    if cfg!(windows) {
        return windows::uninstall();
    }
    if cfg!(target_os = "macos") {
        let _ = sh(
            "launchctl",
            &["bootout", &format!("system/{LAUNCHD_LABEL}")],
        );
        std::fs::remove_file(LAUNCHD_PATH)?;
    } else {
        let _ = sh("systemctl", &["disable", "--now", "seamline-server"]);
        std::fs::remove_file(SYSTEMD_PATH)?;
        let _ = sh("systemctl", &["daemon-reload"]);
    }
    println!("Uninstalled. The data folder is kept.");
    Ok(())
}

#[cfg(windows)]
mod windows {
    //! Windows service through the Service Control Manager (`windows-service`).
    use super::*;
    use std::ffi::OsString;
    use std::sync::Mutex;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const NAME: &str = "SeamlineServer";
    static DATA: Mutex<Option<PathBuf>> = Mutex::new(None);

    define_windows_service!(ffi_main, service_main);

    pub fn run_service(data: &Path) -> Result<(), ServerError> {
        *DATA.lock().expect("data lock") = Some(data.to_owned());
        service_dispatcher::start(NAME, ffi_main)
            .map_err(|e| ServerError::Setup(format!("service: {e}")))
    }

    fn service_main(_args: Vec<OsString>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Mutex::new(Some(tx));
        let handler = move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(tx) = tx.lock().ok().and_then(|mut t| t.take()) {
                    let _ = tx.send(());
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(status) = service_control_handler::register(NAME, handler) else {
            return;
        };
        let report = |state, accept| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });
        };
        report(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        );
        let data = DATA
            .lock()
            .ok()
            .and_then(|d| d.clone())
            .unwrap_or_else(default_data);
        if let Err(e) = serve_blocking(&data, &[], Some(rx)) {
            let _ = std::fs::write(data.join("service-error.txt"), e.to_string());
        }
        report(ServiceState::Stopped, ServiceControlAccept::empty());
    }

    fn err(e: windows_service::Error) -> ServerError {
        ServerError::Setup(format!("{e} (run as administrator)"))
    }

    /// Audit S-6: the service runs a copy in Program Files (writable by administrators only),
    /// not the file beside the app, which the user can replace.
    fn installed_copy(exe: &Path) -> Result<std::path::PathBuf, ServerError> {
        let base = std::env::var_os("ProgramFiles")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"));
        let dir = base.join("Seamline Server");
        let target = dir.join("seamline-server.exe");
        if exe != target {
            std::fs::create_dir_all(&dir)?;
            std::fs::copy(exe, &target)?;
        }
        Ok(target)
    }

    pub fn install(exe: &Path, data: &Path) -> Result<(), ServerError> {
        let exe = &installed_copy(exe)?;
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .map_err(err)?;
        let info = ServiceInfo {
            name: NAME.into(),
            display_name: "Seamline server".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.to_owned(),
            launch_arguments: vec![
                "service".into(),
                "--data".into(),
                data.as_os_str().to_owned(),
            ],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let service = manager
            .create_service(&info, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG)
            .map_err(err)?;
        let _ = service.set_description(
            "Seamline organization server (encrypted spaces, members, activity log)",
        );
        service.start::<&str>(&[]).map_err(err)?;
        // Windows blocks connections coming in by default: the program is let in (any port it
        // listens on), once.
        remove_firewall_rule();
        let added = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Seamline server",
                "dir=in",
            ])
            .args(["action=allow", "enable=yes"])
            .arg(format!("program={}", exe.display()))
            .output()
            .is_ok_and(|o| o.status.success());
        if !added {
            eprintln!(
                "The Windows firewall rule was not added: let seamline-server.exe in by hand."
            );
        }
        println!("Installed: Seamline server starts with Windows (service SeamlineServer).");
        Ok(())
    }

    /// Removes the firewall rule `install` adds.
    fn remove_firewall_rule() {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=Seamline server",
            ])
            .output();
    }

    pub fn uninstall() -> Result<(), ServerError> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(err)?;
        let service = manager
            .open_service(
                NAME,
                ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
            )
            .map_err(err)?;
        let _ = service.stop();
        service.delete().map_err(err)?;
        remove_firewall_rule();
        if let Some(base) = std::env::var_os("ProgramFiles") {
            let _ = std::fs::remove_dir_all(std::path::PathBuf::from(base).join("Seamline Server"));
        }
        println!("Uninstalled. The data folder is kept.");
        Ok(())
    }
}

#[cfg(not(windows))]
mod windows {
    use super::*;
    pub fn run_service(_: &Path) -> Result<(), ServerError> {
        Err(ServerError::Setup(
            "`service` is for Windows; use `run`".into(),
        ))
    }
    pub fn install(_: &Path, _: &Path) -> Result<(), ServerError> {
        Err(ServerError::Setup("Windows only".into()))
    }
    pub fn uninstall() -> Result<(), ServerError> {
        Err(ServerError::Setup("Windows only".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_files() {
        let u = systemd_unit(
            Path::new("/usr/local/bin/seamline-server"),
            Path::new("/var/lib/seamline-server"),
            None,
        );
        assert!(!u.contains("User="));
        assert!(
            systemd_unit(
                Path::new("/x"),
                Path::new("/home/lea/.local/share/cleis/server"),
                Some("1000".into())
            )
            .contains("User=1000\nExecStart")
        );
        assert!(u.contains(
            "ExecStart=\"/usr/local/bin/seamline-server\" run --data \"/var/lib/seamline-server\""
        ));
        assert!(u.contains("ReadWritePaths=\"/var/lib/seamline-server\""));
        let p = launchd_plist(
            Path::new("/usr/local/bin/seamline-server"),
            Path::new("/Library/Application Support/Seamline Server"),
        );
        assert!(p.contains("<string>run</string>"));
        assert!(p.contains("Seamline Server</string>"));
    }
}
