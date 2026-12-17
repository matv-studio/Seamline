//! `seamline-server.toml`, in the data folder (D-63). Every setting has a default; the command line
//! overrides the listening addresses. Written once by `init`, edited by hand afterwards.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FILE: &str = "seamline-server.toml";
/// The configuration's name when the server was part of Cleis (read when it is the only one).
pub const OLD_FILE: &str = "cleis-server.toml";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Addresses to listen on: a VPN address (`10.8.0.1:8443`), every interface (`0.0.0.0:8443`,
    /// `[::]:8443`), or several.
    pub listen: Vec<String>,
    pub backups: Backups,
    /// Codes sent by SMS through any HTTP gateway.
    pub sms: Option<Sms>,
    /// Sign-in with Google or Microsoft accounts (OpenID Connect), by provider name.
    pub oidc: Vec<Oidc>,
    /// Mockup 62b (D-200): the addresses given to members' apps.
    pub addresses: Addresses,
    /// 0.5.4 (Cleis mockup 91): places the server copies its backups to, with their secrets.
    pub copies: Vec<Copy>,
}

/// A place the server copies its backups to (`[[copies]]`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Copy {
    pub id: String,
    #[serde(flatten)]
    pub spec: seamline_proto::org::CopySpec,
}

/// The cards' addresses are given unless listed in `off`; `added` are names (DNS) or addresses
/// the server cannot see on itself (a router's public one), with or without their port.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Addresses {
    pub off: Vec<String>,
    pub added: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: vec!["0.0.0.0:8443".into(), "[::]:8443".into()],
            backups: Backups::default(),
            sms: None,
            oidc: vec![],
            addresses: Addresses::default(),
            copies: vec![],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Backups {
    /// Folder for the automatic copies (relative to the data folder); empty: none.
    pub dir: String,
    pub every_hours: u32,
    pub keep: u32,
}

impl Default for Backups {
    fn default() -> Self {
        Self {
            dir: "backups".into(),
            every_hours: 24,
            keep: 30,
        }
    }
}

/// Any SMS gateway reached by HTTPS: `{to}` and `{code}` are replaced in the URL and the body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sms {
    pub url: String,
    #[serde(default = "post")]
    pub method: String,
    /// `["Authorization: Basic …", "Content-Type: application/x-www-form-urlencoded"]`.
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub body: String,
}

fn post() -> String {
    "POST".into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Oidc {
    /// `google`, `microsoft`, or any name.
    pub name: String,
    /// `https://accounts.google.com`, `https://login.microsoftonline.com/<tenant>/v2.0`.
    pub issuer: String,
    pub client_id: String,
    /// Desktop-app ("installed") clients of Google carry a secret that is not one: it is given to
    /// the apps with the client id. Empty for Microsoft.
    #[serde(default)]
    pub client_secret: String,
    /// E-mail domains accepted (`example-studio.com`); empty: any verified address of a member.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Oldest ID token accepted, in seconds after it was issued (default 600, audit S-15).
    #[serde(default = "default_token_age")]
    pub max_token_age: i64,
}

fn default_token_age() -> i64 {
    600
}

impl Config {
    /// Sign-in methods this server can carry out (the authenticator app always).
    pub fn methods(&self) -> Vec<seamline_proto::org::Method> {
        use seamline_proto::org::Method;
        let mut m = vec![Method::AuthenticatorApp];
        if self.sms.is_some() {
            m.push(Method::Sms);
        }
        for p in &self.oidc {
            if let Some(x) = crate::oidc::method_of(p)
                && !m.contains(&x)
            {
                m.push(x);
            }
        }
        m
    }

    pub fn provider(&self, method: seamline_proto::org::Method) -> Option<&Oidc> {
        self.oidc
            .iter()
            .find(|p| crate::oidc::method_of(p) == Some(method))
    }

    /// S-02: a data folder made when the server was part of Cleis keeps its `cleis-server.toml`.
    pub fn path(data: &Path) -> PathBuf {
        let old = data.join(OLD_FILE);
        if !data.join(FILE).exists() && old.exists() {
            old
        } else {
            data.join(FILE)
        }
    }

    /// Reads the data folder's configuration; defaults when there is none.
    pub fn load(data: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(Self::path(data)) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{FILE}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{FILE}: {e}")),
        }
    }

    /// Writes a commented configuration (first `init`).
    pub fn write_default(data: &Path, listen: &[String]) -> std::io::Result<()> {
        let mut c = Config::default();
        if !listen.is_empty() {
            c.listen = listen.to_vec();
        }
        let body = toml::to_string_pretty(&c).unwrap_or_default();
        let text = format!(
            "# Seamline server configuration (D-63). Restart the server after a change.\n\
             # listen: addresses to serve on (a VPN address, 0.0.0.0:8443 for every interface…).\n\
             # [backups]: automatic copies of the server file; dir relative to this folder.\n\
             # [addresses]: given to members' apps (set from Settings › Server): off = cards'\n\
             #   addresses not given, added = names or addresses with or without their port.\n\
             #\n\
             # Optional sections:\n\
             # [sms]   url = \"https://sms.example-gateway.com/send?to={{to}}\"  method = \"POST\"\n\
             #         headers = [\"Authorization: Bearer …\"]  body = \"Code: {{code}}\"\n\
             #         ({{to}}, {{code}}, {{text}} are replaced; JSON or form bodies are escaped)\n\
             # [[oidc]] name = \"google\"  issuer = \"https://accounts.google.com\"\n\
             #          client_id = \"….apps.googleusercontent.com\"  client_secret = \"…\"\n\
             #          domains = [\"example-studio.com\"]\n\
             # [[oidc]] name = \"microsoft\"\n\
             #          issuer = \"https://login.microsoftonline.com/<tenant id>/v2.0\"  client_id = \"…\"\n\
             # Redirect address to register with the provider: http://127.0.0.1 (desktop app).\n\n{body}"
        );
        std::fs::write(Self::path(data), text)
    }

    /// Writes the configuration again (sending settings changed from the app, D-187), keeping
    /// the file's notes at its head.
    pub fn save(&self, data: &Path) -> std::io::Result<()> {
        let path = Self::path(data);
        let head: String = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .take_while(|l| l.starts_with('#') || l.trim().is_empty())
            .map(|l| format!("{l}\n"))
            .collect();
        let head = if head.trim().is_empty() {
            "# Seamline server configuration (D-63). SMS and Google / Microsoft sign-in can also be\n\
             # set from the app (Cleis: Settings › Server).\n\n"
                .to_owned()
        } else {
            head
        };
        let body = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("toml.new");
        std::fs::write(&tmp, format!("{head}{body}"))?;
        std::fs::rename(&tmp, &path)
    }

    pub fn backups_dir(&self, data: &Path) -> Option<PathBuf> {
        if self.backups.dir.trim().is_empty() || self.backups.every_hours == 0 {
            return None;
        }
        let p = PathBuf::from(&self.backups.dir);
        Some(if p.is_absolute() { p } else { data.join(p) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_round_trip() {
        let d = std::env::temp_dir().join(format!("seamline-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(Config::load(&d).unwrap(), Config::default());
        Config::write_default(&d, &["10.8.0.1:8443".into()]).unwrap();
        let c = Config::load(&d).unwrap();
        assert_eq!(c.listen, vec!["10.8.0.1:8443".to_owned()]);
        assert_eq!(c.backups_dir(&d), Some(d.join("backups")));
        let t: Config = toml::from_str(
            "listen = [\"[::]:9000\"]\n[smtp]\nhost = \"smtp.example-studio.com\"\nfrom = \"Cleis <v@example-studio.com>\"\n[[oidc]]\nname = \"google\"\nissuer = \"https://accounts.google.com\"\nclient_id = \"x\"\n",
        )
        .unwrap();
        // An [smtp] section from before 03/12/2026 (e-mail retired, D-195) is ignored.
        assert_eq!(t.oidc[0].name, "google");
        assert!(toml::from_str::<Config>("listen = 3").is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
