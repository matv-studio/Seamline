//! Organization model shared by the app and `seamline-server` (D-26, D-32, D-59): roles and what
//! they allow, the security policy, invitation codes and the messages of the server protocol.
//! Pure data, no I/O.
//!
//! The server never holds a key that opens a record: every space key reaches a member wrapped to
//! that member's account key (X25519), and a copy may be wrapped to the organization key (held by
//! the administrators) or to the offline recovery key. The server checks who may write, keeps
//! versions and writes the activity log.

use crate::{MemberId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Byte strings travel as base64 in the JSON messages.
pub mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&data_encoding::BASE64.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        data_encoding::BASE64
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }

    pub mod opt {
        use serde::{Deserialize, Deserializer, Serializer};
        pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(v) => s.serialize_some(&data_encoding::BASE64.encode(v)),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|s| {
                    data_encoding::BASE64
                        .decode(s.as_bytes())
                        .map_err(serde::de::Error::custom)
                })
                .transpose()
        }
    }
}

/// Fixed-size keys as base64 too.
pub mod b64_32 {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        super::b64::serialize(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        super::b64::deserialize(d)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

pub mod b64_64 {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        super::b64::serialize(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        super::b64::deserialize(d)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 64 bytes"))
    }
}

// ---------- Roles ----------

/// What a role may do in the spaces it can access (screen 07, "Roles").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Perm {
    /// Reveal passwords in Cleis. Without it the app only copies and fills (checked by the app:
    /// the device holds the space key either way).
    See,
    /// Copy and fill.
    Fill,
    /// Add and edit items (checked by the server).
    Edit,
    /// Move to the trash and erase (checked by the server).
    Delete,
    /// Members, invitations, roles, spaces, policy, encryption.
    Manage,
    /// Activity log and health report of the organization (delegable to Admins, D-67).
    Audit,
    /// Download server backups: the file also holds the server key and the members'
    /// authenticator keys (Super Admin; delegable to Admins, D-67).
    Backups,
    /// Recovery key and server key rotation (Super Admin; delegable to Admins, D-67).
    Keys,
    /// Sign-in rules (verification, methods, remembered devices) and what the activity log
    /// records and keeps (Super Admin; delegable to Admins, D-67).
    Rules,
    /// Who is Admin or Super Admin, what each role may do, backups put back (Super Admin only,
    /// D-60).
    Admins,
}

/// What a Super Admin may grant the Admin role, or take from it (D-67).
pub const DELEGABLE: [Perm; 4] = [Perm::Audit, Perm::Backups, Perm::Keys, Perm::Rules];

impl Perm {
    pub const ALL: [Perm; 10] = [
        Perm::See,
        Perm::Fill,
        Perm::Edit,
        Perm::Delete,
        Perm::Manage,
        Perm::Audit,
        Perm::Backups,
        Perm::Keys,
        Perm::Rules,
        Perm::Admins,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Perm::See => "See passwords",
            Perm::Fill => "Copy, fill",
            Perm::Edit => "Add, edit",
            Perm::Delete => "Delete",
            Perm::Manage => "Manage members and spaces",
            Perm::Audit => "Activity log, health report",
            Perm::Backups => "Server backups",
            Perm::Keys => "Recovery and server keys",
            Perm::Rules => "Sign-in and log rules",
            Perm::Admins => "Admins, roles",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    /// `admin`, `member`, `read_only`, `intern`, or a UUID for a role made by the organization.
    pub id: String,
    pub name: String,
    pub perms: BTreeSet<Perm>,
}

pub const ADMIN: &str = "admin";
/// Given to the organization's creator; can be transferred to another member or shared (D-60).
pub const SUPER_ADMIN: &str = "super_admin";

/// Admin or Super Admin: holds the organization key, can always export.
pub fn is_admin_role(id: &str) -> bool {
    id == ADMIN || id == SUPER_ADMIN
}

impl Role {
    pub fn can(&self, p: Perm) -> bool {
        self.perms.contains(&p)
    }

    pub fn is_admin(&self) -> bool {
        is_admin_role(&self.id)
    }

    pub fn is_super(&self) -> bool {
        self.id == SUPER_ADMIN
    }

    /// The name shown (07/12/2026, user's request): one administrator role, the Super Admin,
    /// shown as "Admin"; the old Admin role is kept by the server only for its list and its
    /// members are made Super Admin by the first Super Admin who opens the organization.
    pub fn label(&self) -> &str {
        if is_admin_role(&self.id) {
            "Admin"
        } else {
            &self.name
        }
    }

    /// Offered in the interface (role menus, the rights table): every role but the old Admin.
    pub fn offered(&self) -> bool {
        self.id != ADMIN
    }

    /// The roles of a new organization (screen 07). Super Admin and Admin cannot be changed or
    /// removed.
    pub fn defaults() -> Vec<Role> {
        let r = |id: &str, name: &str, perms: &[Perm]| Role {
            id: id.into(),
            name: name.into(),
            perms: perms.iter().copied().collect(),
        };
        // D-67: the Admin reads the log; backups, keys and rules stay with the Super Admin until
        // one delegates them.
        let admin = [
            Perm::See,
            Perm::Fill,
            Perm::Edit,
            Perm::Delete,
            Perm::Manage,
            Perm::Audit,
        ];
        vec![
            r(SUPER_ADMIN, "Super Admin", &Perm::ALL),
            r(ADMIN, "Admin", &admin),
            r(
                "member",
                "Member",
                &[Perm::See, Perm::Fill, Perm::Edit, Perm::Delete],
            ),
            r("read_only", "Read only", &[Perm::See, Perm::Fill]),
            r("intern", "Intern", &[Perm::Fill]),
        ]
    }
}

/// Checks a role list sent by a Super Admin: Super Admin first as it is, then Admin with every
/// right but `Admins` save the delegable ones (D-67); names set and unique; other roles hold
/// neither `Admins` nor the delegable rights.
pub fn valid_roles(roles: &[Role]) -> bool {
    let d = Role::defaults();
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let admin_ok = |r: &Role| {
        r.id == d[1].id
            && r.name == d[1].name
            && !r.can(Perm::Admins)
            && Perm::ALL
                .into_iter()
                .filter(|p| *p != Perm::Admins && !DELEGABLE.contains(p))
                .all(|p| r.can(p))
    };
    roles.len() >= 2
        && roles[0] == d[0]
        && admin_ok(&roles[1])
        && roles.iter().all(|r| {
            !r.name.trim().is_empty()
                && names.insert(crate::text::fold(r.name.trim()))
                && ids.insert(r.id.clone())
        })
        && roles.iter().skip(2).all(|r| {
            !is_admin_role(&r.id) && !r.can(Perm::Admins) && !DELEGABLE.iter().any(|p| r.can(*p))
        })
}

/// Roles as kept by an older server, brought to this version: the Super Admin holds every right.
pub fn upgrade_roles(mut roles: Vec<Role>) -> Vec<Role> {
    if let Some(s) = roles.iter_mut().find(|r| r.id == SUPER_ADMIN) {
        s.perms = Perm::ALL.into_iter().collect();
    }
    roles
}

// ---------- Security policy ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogDetail {
    /// Members, roles, spaces, policy, exports.
    AdminActions,
    /// Also creations, edits and deletions.
    Changes,
    /// Also views, copies and fills.
    Everything,
}

/// Second sign-in step an organization may allow (screen 08). E-mail and SMS need the server's
/// `[smtp]` / `[sms]`, Google and Microsoft an `[[oidc]]` provider (D-64); the server says which it
/// can carry out (`Hello::methods`). Security keys are left out (D-60).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    AuthenticatorApp,
    /// Codes by e-mail: retired on 03/12/2026 (user's request, D-195). Kept so that a policy or
    /// a member's factor written before still reads; never offered, never accepted.
    Email,
    Sms,
    Google,
    Microsoft,
}

impl Method {
    pub const ALL: [Method; 4] = [
        Method::AuthenticatorApp,
        Method::Sms,
        Method::Google,
        Method::Microsoft,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Method::AuthenticatorApp => "Authenticator app",
            Method::Email => "Email",
            Method::Sms => "SMS",
            Method::Google => "Google account",
            Method::Microsoft => "Microsoft account",
        }
    }

    /// Signs in through an identity provider (browser) rather than with a typed code.
    pub fn is_identity(self) -> bool {
        matches!(self, Method::Google | Method::Microsoft)
    }
}

/// An identity provider the apps sign in with (OpenID Connect, authorization code with PKCE and a
/// loopback redirect, RFC 8252).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    pub method: Method,
    pub issuer: String,
    pub client_id: String,
    /// Google desktop clients only (not a secret, see the server configuration).
    #[serde(default)]
    pub client_secret: String,
}

/// Starts setting up the second step: the method, and the phone number (SMS) or the ID token
/// (Google, Microsoft). E-mail uses the member's address.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeStart {
    pub method: Method,
    #[serde(default)]
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// A verification code is required to sign in to the server.
    pub code_required: bool,
    /// Per member (04/12/2026): the code is required of the members in `code_for` only.
    pub code_per_member: bool,
    pub code_for: BTreeSet<MemberId>,
    /// Days a device is remembered after a code (0: ask every time).
    pub remember_days: u32,
    pub methods: BTreeSet<Method>,
    /// How long the organization's spaces stay readable without reaching the server.
    pub offline_days: u32,
    /// Health report: flag passwords shorter than this.
    pub min_length: u32,
    /// Health report: flag passwords older than this.
    pub max_age_days: u32,
    /// Mockup 77c: the members may not check the organization's passwords against Have I Been
    /// Pwned.
    pub no_leak_check: bool,
    pub record_activity: bool,
    pub detail: LogDetail,
    pub keep_days: u32,
    pub fill_fields: bool,
    pub type_keys: bool,
    pub read_addresses: bool,
    /// D-177: an item of the organization copied by a member goes away from the clipboard just
    /// after its first paste.
    pub clear_after_paste: bool,
    /// What the organization asks before its spaces show (D-79, D-98). It rules access to the
    /// organization only: how a member opens Cleis and their own vault stays theirs.
    #[serde(alias = "pin")]
    pub access: AccessRule,
}

/// What asks before the organization's spaces show (D-98, mockups 42).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessWith {
    /// A password set by an admin and given to the members.
    #[default]
    Password,
    /// Digits set by an admin (D-79).
    Pin,
    /// Windows Hello or Touch ID of the member's own computer: nothing to set or give.
    Hello,
}

impl AccessWith {
    /// Before D-98 only the PIN existed: a rule saved then has no `with`.
    fn legacy() -> Self {
        AccessWith::Pin
    }
}

/// The organization's password: at least this many characters.
pub const ACCESS_PASSWORD_MIN: usize = 10;

/// Accessing the organization (D-79, D-98): asked on each device before its spaces show, again
/// after `again_hours` or `idle_mins` without use. The server counts wrong passwords and PINs;
/// in a shared folder each computer counts its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessRule {
    pub on: bool,
    #[serde(default = "AccessWith::legacy")]
    pub with: AccessWith,
    /// PIN digits: 4, 6 or 8.
    pub length: u8,
    /// Asked again after this many hours on a device (before 0.5.4; read when `again_secs`
    /// is not set).
    pub again_hours: u32,
    /// 0.5.4 (mockup 92): asked again after this many seconds on a device (30 s to a day).
    pub again_secs: Option<u32>,
    /// Asked again after this many minutes without using Cleis (None: never).
    pub idle_mins: Option<u32>,
    /// Wrong passwords or PINs in a row before the member is locked out (until an admin
    /// unlocks).
    pub tries: u32,
    /// Mockup 67a (08/12/2026): only some tabs of the organization close when it locks
    /// (`parts`); off, all of it, as before.
    pub tabs: bool,
    pub parts: LockParts,
}

/// The tabs of an organization that close when it locks, in "Tabs" (mockup 67a).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LockParts {
    pub vault: bool,
    pub library: bool,
    pub contacts: bool,
    pub calendar: bool,
    /// 0.5.4 (mockup 92).
    pub mail: bool,
    pub billing: bool,
}

impl Default for LockParts {
    fn default() -> Self {
        Self {
            vault: true,
            library: true,
            contacts: false,
            calendar: true,
            mail: false,
            billing: false,
        }
    }
}

impl LockParts {
    /// The parts, by the keys the app uses.
    pub const KEYS: [&'static str; 6] = [
        "vault", "library", "contacts", "calendar", "mail", "billing",
    ];

    pub fn has(&self, part: &str) -> bool {
        match part {
            "vault" => self.vault,
            "library" => self.library,
            "contacts" => self.contacts,
            "calendar" => self.calendar,
            "mail" => self.mail,
            "billing" => self.billing,
            _ => false,
        }
    }

    pub fn flip(&mut self, part: &str) {
        match part {
            "vault" => self.vault = !self.vault,
            "library" => self.library = !self.library,
            "contacts" => self.contacts = !self.contacts,
            "calendar" => self.calendar = !self.calendar,
            "mail" => self.mail = !self.mail,
            "billing" => self.billing = !self.billing,
            _ => {}
        }
    }
}

impl Default for AccessRule {
    fn default() -> Self {
        Self {
            on: false,
            with: AccessWith::Password,
            length: 6,
            again_hours: 8,
            again_secs: None,
            idle_mins: None,
            tries: 5,
            tabs: false,
            parts: LockParts::default(),
        }
    }
}

impl AccessRule {
    /// How long an unlocked device stays unlocked, in seconds (`again_secs`, else
    /// `again_hours`).
    pub fn again(&self) -> i64 {
        match self.again_secs {
            Some(s) => i64::from(s.max(30)),
            None => i64::from(self.again_hours.max(1)) * 3600,
        }
    }

    /// Something is asked before the spaces show.
    pub fn asks(&self) -> bool {
        self.on
    }

    /// Whether `part` of the organization closes when it locks.
    pub fn locks(&self, part: &str) -> bool {
        !self.tabs || self.parts.has(part)
    }

    /// An admin sets a password or a PIN that the members type (not Windows Hello).
    pub fn has_secret(&self) -> bool {
        self.on && self.with != AccessWith::Hello
    }

    /// A password or PIN the rule takes: the PIN's length in digits, a password long enough.
    pub fn accepts(&self, secret: &str) -> bool {
        match self.with {
            AccessWith::Pin => {
                secret.len() == usize::from(self.length)
                    && secret.bytes().all(|b| b.is_ascii_digit())
            }
            AccessWith::Password => secret.chars().count() >= ACCESS_PASSWORD_MIN,
            AccessWith::Hello => false,
        }
    }
}

/// Sets the organization's password or PIN (`/v1/policy/access`, D-98): only its Argon2id
/// digest leaves the admin's app, so a shared folder never holds it in clear.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSecret {
    /// Hex.
    pub salt: String,
    /// Hex of the authentication half of Argon2id(secret, salt).
    pub hash: String,
    pub params: seamline_crypto::KdfParams,
}

/// Typed by a member to check the organization's password or PIN (`/v1/access/check`): the
/// server counts wrong ones.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessCheck {
    pub secret: String,
}

impl Policy {
    /// Whether member `m` must give a code to sign in: everyone's rule, or theirs.
    pub fn code_for_member(&self, m: MemberId) -> bool {
        self.code_required || (self.code_per_member && self.code_for.contains(&m))
    }

    /// Same sign-in and log rules (what `Perm::Rules` guards, D-67).
    pub fn same_rules(&self, o: &Policy) -> bool {
        self.code_required == o.code_required
            && self.code_per_member == o.code_per_member
            && self.code_for == o.code_for
            && self.remember_days == o.remember_days
            && self.methods == o.methods
            && self.record_activity == o.record_activity
            && self.detail == o.detail
            && self.keep_days == o.keep_days
            && self.access == o.access
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            code_required: false,
            code_per_member: false,
            code_for: BTreeSet::new(),
            remember_days: 30,
            methods: [Method::AuthenticatorApp].into_iter().collect(),
            offline_days: 14,
            min_length: 12,
            max_age_days: 365,
            no_leak_check: false,
            record_activity: true,
            detail: LogDetail::Changes,
            keep_days: 365,
            fill_fields: true,
            type_keys: true,
            read_addresses: true,
            // 07/12/2026: on by default, as in the personal settings.
            clear_after_paste: true,
            access: AccessRule::default(),
        }
    }
}

impl Policy {
    /// Whether an event of this kind is written, given the chosen detail.
    pub fn records(&self, action: Action) -> bool {
        self.record_activity
            && match action.level() {
                LogDetail::AdminActions => true,
                LogDetail::Changes => self.detail != LogDetail::AdminActions,
                LogDetail::Everything => self.detail == LogDetail::Everything,
            }
    }
}

// ---------- Activity log ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    SignedIn,
    Viewed,
    Copied,
    Filled,
    Created,
    Edited,
    Deleted,
    Restored,
    Erased,
    Exported,
    Invited,
    Joined,
    MemberChanged,
    Revoked,
    RolesChanged,
    PolicyChanged,
    SpaceCreated,
    SpaceReencrypted,
    KeyRotated,
    BackedUp,
    SpaceRenamed,
    SpaceDeleted,
    SignedOut,
    SpaceReserved,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::SignedIn => "Signed in",
            Action::Viewed => "Viewed",
            Action::Copied => "Copied",
            Action::Filled => "Filled",
            Action::Created => "Created",
            Action::Edited => "Edited",
            Action::Deleted => "Deleted",
            Action::Restored => "Restored",
            Action::Erased => "Erased",
            Action::Exported => "Exported",
            Action::Invited => "Invited",
            Action::Joined => "Joined",
            Action::MemberChanged => "Member changed",
            Action::Revoked => "Revoked",
            Action::RolesChanged => "Roles changed",
            Action::PolicyChanged => "Policy changed",
            Action::SpaceCreated => "Space created",
            Action::SpaceReencrypted => "Re-encrypted",
            Action::KeyRotated => "Key rotated",
            Action::BackedUp => "Backed up",
            Action::SpaceRenamed => "Space renamed",
            Action::SpaceDeleted => "Space deleted",
            Action::SignedOut => "Signed out",
            Action::SpaceReserved => "Space reserved",
        }
    }

    pub fn level(self) -> LogDetail {
        match self {
            Action::Viewed | Action::Copied | Action::Filled => LogDetail::Everything,
            Action::Created
            | Action::Edited
            | Action::Deleted
            | Action::Restored
            | Action::Erased
            | Action::SignedIn => LogDetail::Changes,
            _ => LogDetail::AdminActions,
        }
    }

    /// Events a member's app may report (the server writes the others itself).
    pub fn from_client(self) -> bool {
        matches!(
            self,
            Action::Viewed | Action::Copied | Action::Filled | Action::Exported
        )
    }
}

/// One line of the activity log as the server keeps it. `detail` (item name, field) is sealed
/// to the organization key by the app that reported it: only administrators read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub at: i64,
    pub member: Option<MemberId>,
    pub device: String,
    pub action: Action,
    pub space: Option<SpaceId>,
    /// `kind/id` of the item concerned, if any.
    pub item: Option<String>,
    #[serde(with = "b64::opt", default)]
    pub detail: Option<Vec<u8>>,
    /// Words the server writes itself (a member's name, a role…): never secret.
    #[serde(default)]
    pub note: String,
}

/// Item name and field, sealed in `Event::detail`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDetail {
    pub item: String,
    #[serde(default)]
    pub field: String,
}

pub const DETAIL_CONTEXT: &[u8] = b"cleis/log-detail/v1";
/// Context of the Super Admin key wrapped to each Super Admin.
pub const SUPER_KEY_CONTEXT: &[u8] = b"cleis/super-key";

// ---------- Invitation codes ----------

/// What an invitation code carries (D-59): a one-time token and the first 10 bytes of the
/// SHA-256 of the server's certificate, so the app trusts that server and no other from the
/// first connection. 20 bytes, typed as 8 groups of 4 base32 characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub token: [u8; 10],
    pub pin: [u8; 10],
}

const CODE_ALPHABET: data_encoding::Encoding = data_encoding::BASE32_NOPAD;

impl Invitation {
    pub fn code(&self) -> String {
        let mut b = Vec::with_capacity(20);
        b.extend_from_slice(&self.token);
        b.extend_from_slice(&self.pin);
        let s = CODE_ALPHABET.encode(&b);
        s.as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Reads a typed code: case, spaces, dashes and the look-alikes 0/O, 1/I, 8/B are forgiven.
    pub fn parse(code: &str) -> Option<Self> {
        let s: String = code
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| match c.to_ascii_uppercase() {
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                c => c,
            })
            .collect();
        let b = CODE_ALPHABET.decode(s.as_bytes()).ok()?;
        if b.len() != 20 {
            return None;
        }
        Some(Self {
            token: b[..10].try_into().ok()?,
            pin: b[10..].try_into().ok()?,
        })
    }

    /// Whether a certificate hash matches the pin of this code.
    pub fn matches(&self, cert_sha256: &[u8; 32]) -> bool {
        cert_sha256[..10] == self.pin
    }
}

/// An organization hosted by a server besides its own (S-08): its name, 1 to 32 lower-case
/// letters, digits or `-`, not starting with `-`; reached at `host:port/o/<name>`.
pub fn hosted_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `host:port` from what the person typed (`https://vault.example-studio.lan`,
/// `vault.example-studio.lan:8443`, `10.8.0.1`). Default port 8443. S-08: an hosted
/// organization's path is kept (`10.8.0.1:8443/o/essai`); any other path is dropped.
pub fn server_address(input: &str) -> Option<String> {
    let s = input.trim();
    let s = s.strip_prefix("https://").unwrap_or(s);
    let (s, path) = s.split_once('/').unwrap_or((s, ""));
    let s = s.trim();
    let hosted = path
        .trim_end_matches('/')
        .strip_prefix("o/")
        .filter(|n| hosted_name_ok(n))
        .map(|n| format!("/o/{n}"))
        .unwrap_or_default();
    let host = server_host(s)?;
    Some(format!("{host}{hosted}"))
}

fn server_host(s: &str) -> Option<String> {
    if s.is_empty() || s.contains(char::is_whitespace) || s.starts_with('\\') {
        return None;
    }
    let has_port = s.rsplit_once(':').is_some_and(|(h, p)| {
        !h.is_empty() && !h.ends_with(':') && p.parse::<u16>().is_ok_and(|p| p > 0)
    });
    if has_port && !s.starts_with('[') || s.starts_with('[') && s.contains("]:") {
        Some(s.to_owned())
    } else if s.contains(':') && !s.starts_with('[') {
        // Bare IPv6 address.
        Some(format!("[{s}]:8443"))
    } else {
        Some(format!("{s}:8443"))
    }
}

/// What the single address field of the first launch holds (D-25).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaceKind {
    Server(String),
    Folder(String),
    Sftp(String),
    GitHub(String),
}

pub fn detect_place(input: &str) -> Option<PlaceKind> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("sftp://") {
        return Some(PlaceKind::Sftp(s.to_owned()));
    }
    if lower.starts_with("github.com/") || lower.starts_with("https://github.com/") {
        let repo = s.split("github.com/").nth(1)?.trim_end_matches(".git");
        return Some(PlaceKind::GitHub(repo.trim_end_matches('/').to_owned()));
    }
    if s.starts_with("\\\\") || s.starts_with('/') || s.chars().nth(1) == Some(':') {
        return Some(PlaceKind::Folder(s.to_owned()));
    }
    server_address(s).map(PlaceKind::Server)
}

// ---------- Protocol ----------

/// Domain of the sign-in signature.
pub const SIGN_IN_DOMAIN: &str = "cleis/sign-in/v1";
/// Domain of the signature that proves a joining member holds their account key.
pub const JOIN_DOMAIN: &str = "cleis/join/v1";

/// Bytes a member signs to sign in: the server's challenge and the certificate it presented, so a
/// signature made for one server cannot be replayed to another.
pub fn sign_in_message(nonce: &[u8], cert_sha256: &[u8; 32]) -> Vec<u8> {
    [nonce, cert_sha256].concat()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinRequest {
    #[serde(with = "b64")]
    pub token: Vec<u8>,
    pub name: String,
    pub email: String,
    pub device: String,
    #[serde(with = "b64_32")]
    pub account_public: [u8; 32],
    #[serde(with = "b64_32")]
    pub verify_key: [u8; 32],
    /// Signature of `token | account_public` with the account's Ed25519 key.
    #[serde(with = "b64_64")]
    pub signature: [u8; 64],
    /// Shared folder (D-78): instead of the code (`token` empty), a signature of `account_public`
    /// with the key the code gives (`seamline_server::local::invite_proof`).
    #[serde(default, with = "b64")]
    pub proof: Vec<u8>,
}

impl JoinRequest {
    pub fn signed_bytes(&self) -> Vec<u8> {
        [&self.token[..], &self.account_public[..]].concat()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinReply {
    pub member: MemberId,
    pub org: OrgInfo,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRequest {
    pub member: MemberId,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64_64")]
    pub signature: [u8; 64],
    pub device: String,
    /// Verification code, when the policy asks for one.
    #[serde(default)]
    pub code: Option<String>,
    /// Token given after an earlier code, while the device is remembered.
    #[serde(default)]
    pub remembered: Option<String>,
    /// ID token from the member's identity provider (Google, Microsoft).
    #[serde(default)]
    pub id_token: Option<String>,
    /// The organization's PIN, when its policy asks for one (D-79).
    #[serde(default)]
    pub pin: Option<String>,
    /// The key this computer signs with, when it is one of the member's other computers
    /// (D-193, "Add a device"). None: the member's first key.
    #[serde(with = "b64::opt", default)]
    pub key: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionReply {
    pub token: String,
    #[serde(default)]
    pub remembered: Option<String>,
    /// The policy asks for a verification code and this member has not set one up yet: only
    /// the set-up requests are accepted until then.
    #[serde(default)]
    pub setup_code: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgInfo {
    pub id: uuid::Uuid,
    pub name: String,
    /// SHA-256 of the certificate the server presents now.
    #[serde(with = "b64_32")]
    pub cert: [u8; 32],
    /// Certificate announced by a key rotation: apps accept it too until the switch.
    #[serde(with = "b64::opt", default)]
    pub next_cert: Option<Vec<u8>>,
    /// Organization key (X25519 public): space keys wrapped to it can be opened by any admin.
    #[serde(with = "b64::opt", default)]
    pub org_public: Option<Vec<u8>>,
    /// Offline recovery key (X25519 public), if the admins turned recovery on.
    #[serde(with = "b64::opt", default)]
    pub recovery_public: Option<Vec<u8>>,
    #[serde(default)]
    pub recovery_saved: Option<i64>,
    /// Super Admin key (X25519 public): activity details of reserved spaces are sealed to it
    /// (D-61).
    #[serde(with = "b64::opt", default)]
    pub super_public: Option<Vec<u8>>,
    /// The organization's logo (PNG, square, at most `LOGO_MAX` bytes), shown when it asks for
    /// authentication (D-98).
    #[serde(with = "b64::opt", default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<Vec<u8>>,
}

/// Largest logo kept (the app sends a 128 px PNG).
pub const LOGO_MAX: usize = 96 * 1024;

/// Sets or removes the organization's logo (`/v1/org/logo`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogoSet {
    #[serde(with = "b64::opt", default)]
    pub png: Option<Vec<u8>>,
}

/// Deletes the organization and its server's data (`/v1/org/delete`, Super Admin, D-98): the
/// name typed again.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrgDelete {
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceMode {
    /// A copy of the key is wrapped to the organization key: admins can restore access.
    Standard,
    /// Only the members (and the offline recovery key, if on) hold the key.
    EndToEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    pub id: MemberId,
    pub name: String,
    pub email: String,
    pub role: String,
    pub spaces: Vec<SpaceId>,
    pub two_fa: bool,
    pub export: bool,
    pub last_sign_in: Option<i64>,
    pub last_device: String,
    pub revoked: bool,
    #[serde(with = "b64_32")]
    pub account_public: [u8; 32],
    #[serde(with = "b64_32")]
    pub verify_key: [u8; 32],
    /// Second sign-in step set up (D-64).
    #[serde(default)]
    pub factor: Option<Method>,
    /// Locked out by wrong PINs, until an admin unlocks (D-79).
    #[serde(default)]
    pub pin_locked: bool,
    /// When an admin last unlocked this member (D-98): in a shared folder, a computer that
    /// locked itself after wrong tries opens again once this is later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_reset: Option<i64>,
    /// The member's photo (D-101), `data:image/…` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub photo: Option<String>,
    /// Spaces where the member may do less than the role allows (D-101, mockup 46f).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub limits: BTreeMap<SpaceId, SpaceLimit>,
    /// The member's computers added with a device code (D-193), beside the first one.
    #[serde(default)]
    pub devices: u32,
    /// Groups the invitation named (mockup 58a), for an admin's app to add the member to
    /// (groups are sealed: the server cannot); shown to those who manage members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub join_groups: Vec<crate::GroupId>,
}

impl MemberView {
    /// What the role allows (`role`), narrowed in `space`.
    pub fn may_in(&self, role: &Role, space: SpaceId, p: Perm) -> bool {
        role.can(p) && self.limits.get(&space).is_none_or(|l| l.allows(p))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteView {
    pub id: uuid::Uuid,
    pub name: String,
    pub email: String,
    pub role: String,
    pub spaces: Vec<SpaceId>,
    pub created: i64,
    pub expires: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceView {
    pub id: SpaceId,
    /// Space name and settings, sealed with the space key (as in the vault file).
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
    pub mode: SpaceMode,
    /// Raised by each re-encryption.
    pub key_gen: u32,
    /// The space key wrapped to this member, once someone has wrapped it.
    #[serde(with = "b64::opt", default)]
    pub wrapped: Option<Vec<u8>>,
    /// Admins: the copy wrapped to the organization key (Standard spaces).
    #[serde(with = "b64::opt", default)]
    pub org_wrapped: Option<Vec<u8>>,
    /// Admins: the copy wrapped to the recovery key.
    #[serde(with = "b64::opt", default)]
    pub recovery_wrapped: Option<Vec<u8>>,
    pub members: Vec<MemberId>,
    pub items: u32,
    /// Someone who held the key lost access since the last re-encryption.
    #[serde(default)]
    pub needs_rekey: bool,
    /// Reserved (D-61): end-to-end, its members changed by a Super Admin only, hidden from the
    /// other admins.
    #[serde(default)]
    pub reserved: bool,
    /// D-207: the Super Admin who owns a reserved space (made or reserved it), while they are
    /// still a Super Admin in it; `None`: every Super Admin has the rights.
    #[serde(default)]
    pub owner: Option<MemberId>,
    /// The key's copy for the Super Admin key is kept (its holders send one when missing).
    #[serde(default)]
    pub escrowed: bool,
    /// Super Admins, once a reserved space has no owner: the key's copy for the Super Admin key.
    #[serde(with = "b64::opt", default)]
    pub escrow: Option<Vec<u8>>,
}

/// D-207: the space key of a reserved space wrapped for the Super Admin key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Escrow {
    pub space: SpaceId,
    pub key_gen: u32,
    #[serde(with = "b64")]
    pub wrapped: Vec<u8>,
}

/// The context of a reserved space's key wrapped for the Super Admin key (D-207).
pub fn escrow_context(space: SpaceId) -> Vec<u8> {
    let mut c = b"cleis/escrow/".to_vec();
    c.extend_from_slice(space.0.as_bytes());
    c
}

/// A member who was given a space but has no wrapped key for it yet: any app that holds the key
/// (a member of the space, or an admin through the organization key) wraps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub space: SpaceId,
    pub member: MemberId,
    #[serde(with = "b64_32")]
    pub account_public: [u8; 32],
    /// Who gave the space: an app hands a reserved space's key on only when a Super Admin did.
    #[serde(default)]
    pub granted_by: Option<MemberId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub org: OrgInfo,
    pub me: MemberView,
    pub roles: Vec<Role>,
    pub policy: Policy,
    /// Everyone (names and public keys are needed to share spaces); admins see the details.
    pub members: Vec<MemberView>,
    pub invites: Vec<InviteView>,
    pub spaces: Vec<SpaceView>,
    pub pending: Vec<Pending>,
    /// Admins: the organization private key wrapped to this admin.
    #[serde(with = "b64::opt", default)]
    pub org_key: Option<Vec<u8>>,
    /// Admins promoted since: they wait for an admin app to wrap the organization key for them.
    pub pending_admins: Vec<Pending>,
    /// Super Admins: the Super Admin private key wrapped to this one (D-61).
    #[serde(with = "b64::opt", default)]
    pub super_key: Option<Vec<u8>>,
    /// Super Admins named since: they wait for the Super Admin key.
    #[serde(default)]
    pub pending_supers: Vec<Pending>,
    /// Highest change number on the server.
    pub seq: u64,
    /// Auditors: the last check of the activity log.
    #[serde(default)]
    pub integrity: Option<Integrity>,
    /// Auditors: events kept.
    #[serde(default)]
    pub events: u64,
    /// Second steps the server can carry out (D-64).
    #[serde(default)]
    pub methods: Vec<Method>,
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// The organization's password or PIN has been set (D-79, D-98; never sent by a server).
    #[serde(default)]
    pub pin_set: bool,
    /// Shared folder only (D-98): the digest every computer checks the password or PIN against
    /// (it is in the folder anyway). A server never sends it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_secret: Option<AccessSecret>,
    /// 0.5.5 (Cleis D-300), Super Admins: the organization came here from another place;
    /// who has followed is read from the members' sign-ins since `at` (mockup 90).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_in: Option<MovedIn>,
    /// 0.5.5, Admins: since when this place holds the organization (seconds since 1970): the
    /// date of a move made before the new place kept it (`moved_in`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub here_since: Option<i64>,
    /// 0.5.10 (S-18): the spaces of which an organization has one, by use (`NewSpace::only`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub only: std::collections::BTreeMap<String, SpaceId>,
}

/// 0.5.5: a move kept by the new place (`POST /v1/moved-in`, Super Admin), so that every Super
/// Admin, on any computer, sees who has followed until the old place's last day.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MovedIn {
    /// The old place's address.
    pub from: String,
    /// When the members were sent here (seconds since 1970).
    pub at: i64,
    /// The old place's last day (days since 1970); 0 when not known (a move made before 0.5.5).
    pub until: i64,
}

/// A record as stored on the server: the same sealed row as in the vault file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub kind: String,
    pub id: String,
    pub space: SpaceId,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
    pub rev: i64,
    pub updated: i64,
    pub deleted: Option<i64>,
    /// Milliseconds: the later change wins.
    pub changed: i64,
    #[serde(default)]
    pub key_gen: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Pull {
    pub since: u64,
    /// Spaces to send whole, whatever their change numbers (a space just shared with this
    /// member).
    #[serde(default)]
    pub full: Vec<SpaceId>,
    /// Where the first of `full` resumes: the last `(kind, id)` already sent (D-157: a space
    /// with files comes in several answers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_after: Option<(String, String)>,
    /// 0.5.4: file pieces (`blob` rows) sent without their bytes; the app asks for them by
    /// [`Pieces`] when a file is opened (nothing of the organization kept on the computers).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lazy_blobs: bool,
}

/// 0.5.4: file pieces asked by id (`POST /v1/pieces`), answered as rows of the spaces the
/// caller reaches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pieces {
    pub ids: Vec<String>,
}

/// Bytes of sealed rows a pull answer carries at most (at least one row): a vault with files
/// comes in several answers (D-157).
pub const PULL_BYTES: usize = 24 << 20;

/// What an invitation code is for, asked before joining (first launch shows it).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteLookup {
    #[serde(with = "b64")]
    pub token: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteInfo {
    pub org: String,
    pub name: String,
    pub email: String,
}

/// Unauthenticated greeting: which organization answers at this address.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hello {
    pub name: String,
    pub version: String,
    /// Methods a member may set up: carried out by this server and allowed by the policy.
    #[serde(default)]
    pub methods: Vec<Method>,
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// Mockup 62 (D-200): every `host:port` the server is reached at, as given by its admins;
    /// the apps switch to one that answers with the same certificate. Empty before 0.3.8.
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// One address of the server as an admin sees it (mockup 62b): a network card read by the
/// server (`card`: its name, `speed` in Mbit/s), or one added by hand.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerAddress {
    /// An IP address or a name, without the port.
    pub address: String,
    #[serde(default)]
    pub card: Option<String>,
    #[serde(default)]
    pub speed: Option<u32>,
    /// Given to members' apps.
    pub on: bool,
    /// Added by hand (removable).
    #[serde(default)]
    pub added: bool,
}

/// The server's addresses (mockup 62b): those of its cards, those added, and the port.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerAddresses {
    pub port: u16,
    pub list: Vec<ServerAddress>,
}

/// What an admin changes (mockup 62b): the cards not given, the addresses added.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAddresses {
    pub off: Vec<String>,
    pub added: Vec<String>,
}

/// What the server sends with, as an admin sees it (mockup 57, D-187): secrets are never sent
/// back, only whether one is set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Sending {
    pub sms: Option<SmsSetting>,
    #[serde(default)]
    pub oidc: Vec<OidcSetting>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SmsSetting {
    pub url: String,
    pub method: String,
    /// `Name: value`. Read back, values are hidden (`Name: ••••`); a value left so keeps the
    /// one the server has.
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub body: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OidcSetting {
    /// `google` or `microsoft`.
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    /// Sent to the server: the new secret, or `None` to keep the one it has. Read back:
    /// `Some("")` when one is kept, `None` otherwise.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// A header value hidden when read back.
pub const HIDDEN: &str = "••••";

/// One section changed: `sms`, `google` or `microsoft`; `None` turns it off.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SetSending {
    pub section: String,
    #[serde(default)]
    pub sms: Option<SmsSetting>,
    #[serde(default)]
    pub oidc: Option<OidcSetting>,
}

/// A test SMS to the phone given (`Sms`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestSending {
    pub method: Method,
    #[serde(default)]
    pub to: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Changes {
    pub rows: Vec<Row>,
    /// `(kind, id)` erased for good.
    pub purged: Vec<(String, String)>,
    pub seq: u64,
    /// Spaces asked whole not finished in this answer (the first resumes after `full_after`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub full_rest: Vec<SpaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_after: Option<(String, String)>,
    /// 0.5.10 (S-18), in a push: `(kind, id)` of `rows` written again by an app that knew they
    /// were erased (Ctrl+Z after a deletion): the server takes them back. Without it, a row
    /// erased there stays refused: an older copy never brings it back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub again: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PushReply {
    pub seq: u64,
    /// `(kind, id)` the server refused (no right, older than its copy, old key).
    pub refused: Vec<(String, String)>,
    /// 0.5.8: why each of `refused` was refused, in the same order (English, for the logs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_why: Vec<String>,
}

/// 0.5.8 (Cleis mockup 97): a line of the server's log, read by admins (`GET /v1/logs`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLogLine {
    pub at: i64,
    /// `error`, `warning`, `info` or `done`.
    pub level: String,
    /// What it is about: Server, Push, Sign-in, Join, Members, Backup, Copies, Update, Admin.
    pub source: String,
    pub message: String,
    #[serde(default)]
    pub detail: String,
    /// The member it is about, by name (empty: the server itself).
    #[serde(default)]
    pub member: String,
}

/// The server's log, newest first (30 days kept).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ServerLogs {
    pub lines: Vec<ServerLogLine>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewSpace {
    pub id: SpaceId,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
    pub mode: SpaceMode,
    #[serde(default)]
    pub reserved: bool,
    #[serde(with = "b64")]
    pub wrapped: Vec<u8>,
    #[serde(with = "b64::opt", default)]
    pub org_wrapped: Option<Vec<u8>>,
    #[serde(with = "b64::opt", default)]
    pub recovery_wrapped: Option<Vec<u8>>,
    /// 0.5.10 (S-18): the organization has one space of this use only (`calendar`, `unfiled`,
    /// `admins`…, a name of the apps'); refused (`only_one`) when another one holds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<String>,
}

/// 0.5.10 (S-18): `POST /v1/spaces/only`: the space that holds a use of which an organization
/// has one. The first asked keeps it; the answer (`State::only`'s value) says which.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlySpace {
    pub only: String,
    pub space: SpaceId,
}

/// The uses whose space is never deleted: the organization's common space (its calendar, its
/// Stack, its shared choices) and its admins' one.
pub const KEPT_SPACES: &[&str] = &["calendar", "admins"];

/// Whether `s` names a use (`State::only`): 1 to 32 lower-case letters, digits or dots.
pub fn is_space_use(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.')
}

/// A whole space under a new key (screen 10): every row re-sealed, the key wrapped again for
/// each member.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rekey {
    pub space: SpaceId,
    pub key_gen: u32,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
    pub mode: SpaceMode,
    pub wraps: Vec<Wrap>,
    #[serde(with = "b64::opt", default)]
    pub org_wrapped: Option<Vec<u8>>,
    #[serde(with = "b64::opt", default)]
    pub recovery_wrapped: Option<Vec<u8>>,
    pub rows: Vec<Row>,
    /// S-19: the other rows were sent before, in parts (`/v1/spaces/rekey-rows`).
    #[serde(default)]
    pub staged: bool,
}

/// S-19: some rows of a space sealed with its next key, sent before the [`Rekey`] that puts
/// them all in place at once (a space with files does not fit in one request).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RekeyRows {
    pub space: SpaceId,
    pub key_gen: u32,
    /// The first part: what an earlier attempt left is dropped.
    #[serde(default)]
    pub first: bool,
    pub rows: Vec<Row>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrap {
    pub space: SpaceId,
    pub member: MemberId,
    #[serde(with = "b64")]
    pub wrapped: Vec<u8>,
    /// The member's key it is wrapped to (D-193: a member's other computers have their own):
    /// `Pending::account_public`. None: the member's first key.
    #[serde(with = "b64::opt", default)]
    pub key: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Grants {
    pub wraps: Vec<Wrap>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminKeys {
    /// The organization private key wrapped to each admin (space field unused).
    pub wraps: Vec<Wrap>,
    /// Set once, by the first admin.
    #[serde(with = "b64::opt", default)]
    pub org_public: Option<Vec<u8>>,
}

/// The Super Admin key: set once by the first Super Admin, then wrapped for each new one.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuperKeys {
    pub wraps: Vec<Wrap>,
    #[serde(with = "b64::opt", default)]
    pub super_public: Option<Vec<u8>>,
}

/// Reserves a space or frees it (Super Admin).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reserve {
    pub id: SpaceId,
    pub reserved: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NewInvite {
    pub name: String,
    pub email: String,
    pub role: String,
    pub spaces: Vec<SpaceId>,
    /// The server's address as members reach it: put in the invitation e-mail (audit L-17).
    #[serde(default)]
    pub address: String,
    /// Shared folder (D-78): the code is made by the inviting app; only this goes to the folder.
    #[serde(default)]
    pub secret: Option<InviteSecret>,
    /// How long the code works (mockup 58a): days, or `None` for the server's default (7).
    #[serde(default)]
    pub days: Option<u32>,
    /// The code works until used or revoked.
    #[serde(default)]
    pub forever: bool,
    /// Groups to add the member to once joined (an admin's app does it).
    #[serde(default)]
    pub groups: Vec<crate::GroupId>,
}

/// "Add a device" (D-193, mockup 58d): a code that adds another computer to an existing member.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInvite {
    pub member: MemberId,
    #[serde(default)]
    pub days: Option<u32>,
    #[serde(default)]
    pub forever: bool,
    /// The server's address as members reach it: put in the e-mail.
    #[serde(default)]
    pub address: String,
}

/// An invitation that never expires (`InviteView::expires`).
pub const NO_EXPIRY: i64 = i64::MAX;

/// What an invitation keeps of its code when the code must not be known to the folder's readers
/// (D-78): its hash, and the public key of the proof it gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSecret {
    #[serde(with = "b64_32")]
    pub token_hash: [u8; 32],
    #[serde(with = "b64_32")]
    pub proof_key: [u8; 32],
}

/// A new code for an invitation (Resend).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewInvite {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub secret: Option<InviteSecret>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteReply {
    pub id: uuid::Uuid,
    pub code: String,
    /// Sent by e-mail by the server (its `[smtp]` is set up).
    #[serde(default)]
    pub emailed: bool,
}

/// `/v1/wait` (D-192): the count of writes the server went through, and its start (a restart
/// counts again from 0). The app syncs as soon as it changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Live {
    pub seq: u64,
    pub run: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MemberChange {
    pub member: MemberId,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub spaces: Option<Vec<SpaceId>>,
    #[serde(default)]
    pub export: Option<bool>,
    /// D-101 (mockup 46f): what the member may not do in these spaces, below the role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<BTreeMap<SpaceId, SpaceLimit>>,
    /// 07/12/2026: the member's photo set by an administrator (`data:image/…`; `Some("")` takes
    /// it away), as the member's own in Settings › Profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub photo: Option<String>,
    /// 09/12/2026: the member's name corrected by an administrator (a typo at the invitation);
    /// the member's own Edit profile changes it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// What a member may not do in one space although the role allows it (D-101, mockup 46f): a
/// space narrows the role, never widens it. Administrators have none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLimit {
    /// No adding, changing or moving to the trash (checked by the server).
    #[serde(default)]
    pub no_edit: bool,
    /// Passwords never shown, only copied and filled (checked by the app, as `Perm::See`).
    #[serde(default)]
    pub no_show: bool,
}

impl SpaceLimit {
    pub fn is_none(&self) -> bool {
        !self.no_edit && !self.no_show
    }

    /// Whether `p` stays allowed in the space.
    pub fn allows(&self, p: Perm) -> bool {
        match p {
            Perm::Edit | Perm::Delete => !self.no_edit,
            Perm::See => !self.no_show,
            _ => true,
        }
    }
}

/// A member's own name and e-mail (Settings › Profile), and photo (D-101, mockup 46c).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProfileChange {
    pub name: String,
    pub email: String,
    /// `data:image/…` URL; `Some("")` takes it away; `None` leaves it (older apps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub photo: Option<String>,
}

/// My calendar published as a link (D-163): the server serves `ics` at `/cal/<token>.ics` to
/// anyone holding the link; `None` stops it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublishCalendar {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ics: Option<String>,
}

/// D-251: the next number of a counter kept by the server (an invoice's, a project's), never
/// given twice; `floor` is the least it may be (a counter carried on from another tool).
///
/// S-06: `key`, when given, names what the number is for (an invoice's id): asked again with
/// the same counter and key, the server gives back the same number instead of the next one,
/// so an app whose reply was lost asks again without leaving a gap (French invoices: a
/// continuous series, CGI ann. II art. 242 nonies A).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NextNumber {
    pub name: String,
    #[serde(default)]
    pub floor: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NumberReply {
    pub value: i64,
    /// S-06: the number was already given for this key (a repeated request).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
}

/// A counter key (S-06): 1 to 128 printable ASCII characters, no space.
pub fn counter_key_ok(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_graphic())
}

/// S-06: a counter and its last number given (`POST /v1/counters`, a member's read: an app
/// shows the next number, or exports an organization with its series).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterView {
    pub name: String,
    pub value: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CountersReply {
    #[serde(default)]
    pub counters: Vec<CounterView>,
}

/// S-07: a reserved space's owner hands it to another Super Admin already in it (D-207 had
/// no way to do so: the space went to every Super Admin when its owner left it).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SetOwner {
    pub space: SpaceId,
    pub owner: MemberId,
}

/// A counter's name: 1 to 64 lower-case letters, digits, `.`, `_` or `-`.
pub fn counter_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Largest published calendar kept by the server.
pub const PUBLISHED_MAX: usize = 4 * 1024 * 1024;

/// Largest member photo kept by the server (a 96 px JPEG weighs about 5 KB).
pub const PHOTO_MAX: usize = 24 * 1024;

/// A computer where this member is signed in or remembered (Settings › Devices).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    pub device: String,
    pub last_active: i64,
    /// The verification code is not asked until then.
    #[serde(default)]
    pub remembered_until: Option<i64>,
    /// The device making the request.
    pub current: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceRef {
    pub device: String,
}

/// New sealed name of a space (rename).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpaceUpdate {
    pub id: SpaceId,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdOnly {
    pub id: uuid::Uuid,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub action: Action,
    #[serde(default)]
    pub space: Option<SpaceId>,
    #[serde(default)]
    pub item: Option<String>,
    #[serde(with = "b64::opt", default)]
    pub detail: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogQuery {
    #[serde(default)]
    pub member: Option<MemberId>,
    #[serde(default)]
    pub action: Option<Action>,
    #[serde(default)]
    pub space: Option<SpaceId>,
    /// Unix seconds.
    #[serde(default)]
    pub after: Option<i64>,
    /// Events before this number (paging, newest first).
    #[serde(default)]
    pub before: Option<u64>,
    pub limit: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogPage {
    pub events: Vec<Event>,
    pub total: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integrity {
    pub checked: u64,
    pub intact: bool,
    /// First problem found, in words.
    #[serde(default)]
    pub problem: Option<String>,
    pub at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeSetup {
    /// Base32 key for the authenticator app.
    pub secret: String,
    /// E-mail, SMS: where the code went (masked).
    #[serde(default)]
    pub sent_to: String,
    /// Google, Microsoft: set up already (nothing to confirm).
    #[serde(default)]
    pub done: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeCheck {
    pub code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Versions {
    pub kind: String,
    pub id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VersionList {
    pub rows: Vec<Row>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recovery {
    #[serde(with = "b64")]
    pub public: Vec<u8>,
    /// Space keys wrapped to the new recovery key.
    pub wraps: Vec<Wrap>,
}

/// Error body of a refused request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiError {
    /// Stable code the app acts on: `code_required`, `code_sent`, `identity_google`,
    /// `identity_microsoft`, `wrong_code`, `setup_code`, `forbidden`, `revoked`, `expired`,
    /// `not_found`, `bad_request`, `unauthorized`.
    pub error: String,
    pub message: String,
    /// The organization PIN's length, with `pin_required`, `wrong_pin` and `pin_locked` (D-79).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_length: Option<u8>,
    /// With the same codes: a password is asked, not a PIN (D-98).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub password: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_code_round_trip() {
        let inv = Invitation {
            token: [7; 10],
            pin: [0xab; 10],
        };
        let code = inv.code();
        assert_eq!(code.len(), 32 + 7);
        assert_eq!(Invitation::parse(&code), Some(inv.clone()));
        // Typed loosely: lower case, spaces, look-alikes.
        let loose = code.to_lowercase().replace('-', " ").replace('o', "0");
        assert_eq!(Invitation::parse(&loose), Some(inv.clone()));
        assert_eq!(Invitation::parse("K7Q2-9MXA"), None);
        let mut cert = [0u8; 32];
        cert[..10].copy_from_slice(&[0xab; 10]);
        assert!(inv.matches(&cert));
        cert[3] = 0;
        assert!(!inv.matches(&cert));
    }

    #[test]
    fn addresses_and_places() {
        assert_eq!(
            server_address("https://vault.example-studio.lan/").as_deref(),
            Some("vault.example-studio.lan:8443")
        );
        assert_eq!(
            server_address("10.8.0.1:9000").as_deref(),
            Some("10.8.0.1:9000")
        );
        assert_eq!(server_address("fd00::1").as_deref(), Some("[fd00::1]:8443"));
        assert_eq!(
            server_address("[fd00::1]:9000").as_deref(),
            Some("[fd00::1]:9000")
        );
        // S-08: an hosted organization's path is kept, any other dropped.
        assert_eq!(
            server_address("10.8.0.1/o/essai/").as_deref(),
            Some("10.8.0.1:8443/o/essai")
        );
        assert_eq!(
            server_address("https://vault.example-studio.lan:9443/o/essai").as_deref(),
            Some("vault.example-studio.lan:9443/o/essai")
        );
        assert_eq!(
            server_address("[fd00::1]:9000/o/essai").as_deref(),
            Some("[fd00::1]:9000/o/essai")
        );
        assert_eq!(
            server_address("10.8.0.1/o/Bad Name").as_deref(),
            Some("10.8.0.1:8443")
        );
        assert_eq!(
            server_address("10.8.0.1/other").as_deref(),
            Some("10.8.0.1:8443")
        );
        assert_eq!(server_address(""), None);
        assert_eq!(
            detect_place("\\\\nas\\cleis"),
            Some(PlaceKind::Folder("\\\\nas\\cleis".into()))
        );
        assert_eq!(
            detect_place("sftp://nas.example-studio.lan/cleis"),
            Some(PlaceKind::Sftp(
                "sftp://nas.example-studio.lan/cleis".into()
            ))
        );
        assert_eq!(
            detect_place("https://github.com/example-studio/vault.git"),
            Some(PlaceKind::GitHub("example-studio/vault".into()))
        );
        assert_eq!(
            detect_place("vault.example-studio.lan"),
            Some(PlaceKind::Server("vault.example-studio.lan:8443".into()))
        );
    }

    #[test]
    fn roles_and_policy() {
        let roles = Role::defaults();
        assert!(valid_roles(&roles));
        assert!(roles[0].is_super() && roles[0].can(Perm::Admins));
        assert!(roles[1].can(Perm::Manage) && !roles[1].can(Perm::Admins));
        assert!(!roles[4].can(Perm::See) && roles[4].can(Perm::Fill));
        // D-67: a Super Admin delegates or takes back the log, backups, keys and rules.
        let mut delegated = roles.clone();
        delegated[1].perms.remove(&Perm::Audit);
        delegated[1].perms.insert(Perm::Backups);
        assert!(valid_roles(&delegated));
        let mut bad = roles.clone();
        bad[1].perms.remove(&Perm::Manage);
        assert!(!valid_roles(&bad));
        let mut bad = roles.clone();
        bad[1].perms.insert(Perm::Admins);
        assert!(!valid_roles(&bad));
        let mut bad = roles.clone();
        bad[2].perms.insert(Perm::Backups);
        assert!(!valid_roles(&bad));
        let mut bad = roles.clone();
        bad[0].perms.remove(&Perm::Keys);
        assert!(!valid_roles(&bad));
        let mut dup = roles.clone();
        dup[3].name = "member".into();
        assert!(!valid_roles(&dup));
        let mut sneaky = roles.clone();
        sneaky[2].perms.insert(Perm::Admins);
        assert!(!valid_roles(&sneaky));

        let mut p = Policy::default();
        assert!(p.records(Action::Edited) && !p.records(Action::Copied));
        p.detail = LogDetail::AdminActions;
        assert!(p.records(Action::Revoked) && !p.records(Action::Edited));
        p.record_activity = false;
        assert!(!p.records(Action::Revoked));
    }
}

// ---------- 0.5.4: the organization's data and its backups, kept by the server ----------

/// `GET /v1/storage` (Backups permission): where the server keeps the organization, its
/// backups and the copies it makes elsewhere. No secret ever comes back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Storage {
    /// The server's data folder, as the server's machine names it.
    pub data_dir: String,
    /// Bytes of the organization's data (its file and what goes with it).
    pub data_bytes: u64,
    /// The backups folder; empty when automatic backups are off.
    pub backups_dir: String,
    pub every_hours: u32,
    pub keep: u32,
    /// Newest first: on the server, then those seen at each copy at its last run.
    pub backups: Vec<BackupFile>,
    pub copies: Vec<CopyView>,
    /// 0.5.5: the data folder being moved there (`POST /v1/storage/relocate`); the server
    /// starts again from it once the copy is done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocating: Option<String>,
    /// 0.5.5: the last move of the data folder that failed, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocate_error: Option<String>,
    /// 0.5.5 (Cleis D-300, mockup 93): the organization's Stack as files on the server
    /// (`<data>/Stack`, the Readable folders), once the server keeps it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<StackPlace>,
}

/// Where the server keeps the organization's Stack, and what it holds there.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackPlace {
    /// The folder, as the server's machine names it.
    pub dir: String,
    pub files: u64,
    pub bytes: u64,
}

/// 0.5.6 (Cleis D-303): the organization's Stack, kept as files by its server. One file of it:
/// its path (with `/`, under the Stack folder), its SHA-256 now, its size, and the SHA-256 an app
/// last wrote there (`None`: put there by hand); `hash != written`: changed on the server's
/// machine since.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackEntry {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub written: Option<String>,
}

/// `GET /v1/stack/index`: every file of the Stack folder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackIndex {
    pub files: Vec<StackEntry>,
}

/// `POST /v1/stack/put`: a file written there (made or replaced) by an app.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackPut {
    pub path: String,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

/// `POST /v1/stack/get`: a file read; `take`: its change on the server's machine is taken by
/// this app (one app merges it), the file then counts as written as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackGet {
    pub path: String,
    pub take: bool,
}

/// The answer of `/v1/stack/get`; `taken`: false when another app took the change first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackFile {
    pub path: String,
    pub hash: String,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
    pub taken: bool,
}

/// `POST /v1/stack/remove`: a file removed, only while it is still `hash`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StackRemove {
    pub path: String,
    pub hash: String,
}

/// 0.5.5 (Cleis D-300): `GET /v1/storage/folders?at=` (Super Admin): the disks of the server's
/// machine and the folders of one of them, to choose where its data goes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Folders {
    /// The folder listed (empty: only the disks).
    pub at: String,
    pub disks: Vec<DiskView>,
    pub folders: Vec<FolderEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskView {
    /// As people know it (`E:`, `DATA`, `/share/CACHEDEV1_DATA`).
    pub name: String,
    /// Where it starts (`E:\`, `/mnt/data`).
    pub mount: String,
    pub free: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FolderEntry {
    pub name: String,
    /// Nothing in it.
    pub empty: bool,
}

/// 0.5.5: `POST /v1/storage/folders` (Super Admin): a folder made (neither field), renamed, or
/// removed (only when empty).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FolderChange {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rename_to: Option<String>,
    pub remove: bool,
}

/// 0.5.5: `POST /v1/storage/relocate` (Super Admin): the data folder moved to `to`, on the same
/// machine; the server is not moved and keeps its address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Relocate {
    pub to: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupFile {
    pub name: String,
    /// Seconds since 1970.
    pub at: i64,
    pub bytes: u64,
    /// `None`: on the server; else the copy's id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy: Option<String>,
    /// Made by hand (Back up now), by this member.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// A place the server copies its backups to, as shown to the app.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CopyView {
    pub id: String,
    /// `sftp` or `webdav`.
    pub kind: String,
    /// `user@host:path` or the folder's address.
    pub place: String,
    pub every_hours: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A copy given to the server (`POST /v1/storage/copies`): its secret stays on the server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CopySpec {
    /// `sftp`, `webdav` or (0.5.5) `smb`.
    pub kind: String,
    /// SFTP and SMB: host name or address; WebDAV: the folder's address, `https://` (the
    /// certificate pinned at the first sight) or, 0.5.5, `http://` on a private address only.
    pub host: String,
    pub port: u16,
    /// SMB: `DOMAIN\user` or `user`.
    pub user: String,
    /// SFTP: the folder on the machine; SMB: the share, then its folders (`Backups/Cleis`).
    pub path: String,
    pub password: String,
    /// SFTP: a private key (OpenSSH), used before the password.
    pub key: String,
    /// SFTP: the machine's key (`SHA256:…`), kept at the first connection when empty.
    pub host_key: String,
    pub every_hours: u32,
}

/// `POST /v1/storage/copies`: one change at a time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CopyChange {
    /// Added (no `id`) or put in place of the copy `id` (Move…).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec: Option<CopySpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Disconnect: the copy stops; what it holds stays there.
    pub remove: bool,
}

/// `POST /v1/storage/restore`, `/v1/storage/delete`, `GET /v1/storage/file?name=`: a backup
/// of the server by its name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupName {
    pub name: String,
}
