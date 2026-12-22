//! Requests of the server protocol (`seamline_proto::org`). Every request but `hello`, `join`,
//! `challenge` and `session` carries a session token; the caller's role decides what passes.

use crate::local::{now, random_bytes};
use crate::{ApiErr, App, INVITE_DAYS, Peer, SESSION_SECS, db};
use axum::extract::{DefaultBodyLimit, FromRequestParts, State};
use axum::http::{StatusCode, request::Parts};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rusqlite::{Connection, OptionalExtension, params};
use seamline_crypto::{VerifyingKey, hex, sha256, verify};
use seamline_proto::org::*;
use seamline_proto::{MemberId, SpaceId};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;
use uuid::Uuid;

type Res<T> = Result<Json<T>, ApiErr>;

/// Requests sent before signing in stay small (audit S-4).
const OPEN_LIMIT: usize = 64 * 1024;

pub fn router(app: Arc<App>) -> Router {
    let small = || DefaultBodyLimit::max(OPEN_LIMIT);
    Router::new()
        .route("/v1/hello", get(hello))
        .route("/v1/moved", get(moved))
        .route("/v1/move-out", post(move_out).layer(small()))
        .route("/v1/moved-in", post(moved_in).layer(small()))
        .route("/v1/health", get(health))
        .route("/v1/invite-info", post(invite_info).layer(small()))
        .route("/v1/join", post(join).layer(small()))
        .route("/v1/challenge", post(challenge).layer(small()))
        .route("/v1/session", post(session).layer(small()))
        .route("/v1/members/reset-step", post(reset_step))
        .route("/v1/members/reset-pin", post(reset_pin))
        .route("/v1/policy/access", post(set_access))
        .route("/v1/access/check", post(check_access))
        .route("/v1/org/logo", post(set_logo))
        .route("/v1/org/delete", post(delete_org))
        .route("/v1/members/sign-out", post(sign_out_member))
        .route("/v1/state", get(state))
        .route("/v1/wait", get(wait))
        .route("/v1/pull", post(pull))
        .route("/v1/push", post(push))
        .route("/v1/spaces", post(create_space))
        .route("/v1/spaces/rekey", post(rekey))
        .route("/v1/spaces/rekey-rows", post(rekey_rows))
        .route("/v1/grants", post(grants))
        .route("/v1/admin-keys", post(admin_keys))
        .route("/v1/super-keys", post(super_keys))
        .route("/v1/spaces/reserve", post(reserve))
        .route("/v1/spaces/escrow", post(escrow))
        .route("/v1/spaces/owner", post(set_owner))
        .route("/v1/members", post(update_member))
        .route("/v1/members/revoke", post(revoke))
        .route("/v1/members/transfer", post(transfer))
        .route("/v1/invites", post(invite))
        .route("/v1/invites/revoke", post(revoke_invite))
        .route("/v1/invites/renew", post(renew_invite))
        .route("/v1/invites/device", post(device_invite))
        .route("/v1/members/groups-done", post(groups_done))
        .route("/v1/roles", post(set_roles))
        .route("/v1/policy", post(set_policy))
        .route("/v1/log", post(report))
        .route("/v1/log/query", post(query_log))
        .route("/v1/log/verify", post(verify_log))
        .route("/v1/me", post(profile))
        .route("/v1/me/devices", post(devices))
        .route("/v1/me/devices/sign-out", post(sign_out))
        .route("/v1/me/calendar", post(publish_calendar))
        .route("/v1/counter", post(next_number))
        .route("/v1/counters", post(counters))
        .route("/cal/{file}", get(published_calendar))
        .route("/v1/spaces/update", post(update_space))
        .route("/v1/spaces/delete", post(delete_space))
        .route("/v1/spaces/only", post(only_space).layer(small()))
        .route("/v1/me/code", post(code_setup))
        .route("/v1/me/code/confirm", post(code_confirm))
        .route("/v1/versions", post(versions))
        .route("/v1/recovery", post(recovery))
        .route("/v1/rotate", post(rotate))
        .route("/v1/sending", get(sending).post(set_sending))
        .route("/v1/server-update", get(update_status).post(update_server))
        // S-10: the archive brought by the app (a server that cannot reach GitHub).
        .route(
            "/v1/server-update/archive",
            post(update_server_given).layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route(
            "/v1/addresses",
            get(server_addresses).post(set_server_addresses),
        )
        .route("/v1/sending/test", post(test_sending))
        .route("/v1/backup", get(backup))
        .route("/v1/pieces", post(pieces))
        // 0.5.6 (Cleis D-303): the organization's Stack as files on the server.
        .route("/v1/stack/index", get(crate::stack::index))
        .route("/v1/stack/get", post(crate::stack::get_file))
        .route(
            "/v1/stack/put",
            post(crate::stack::put_file).layer(DefaultBodyLimit::max(160 * 1024 * 1024)),
        )
        .route("/v1/stack/remove", post(crate::stack::remove_file))
        .route("/v1/logs", get(crate::serverlog::list))
        .route("/v1/storage", get(crate::storage::view))
        .route("/v1/storage/backup", post(crate::storage::back_up_now))
        .route("/v1/storage/file", get(crate::storage::file))
        .route("/v1/storage/restore", post(crate::storage::restore_named))
        .route("/v1/storage/delete", post(crate::storage::delete))
        .route("/v1/storage/copies", post(crate::storage::copies))
        .route("/v1/storage/relocate", post(crate::relocate::relocate))
        .route(
            "/v1/storage/folders",
            get(crate::relocate::folders).post(crate::relocate::change_folder),
        )
        .route(
            "/v1/restore",
            post(restore).layer(DefaultBodyLimit::disable()),
        )
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(app.clone(), changes))
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            moved_guard,
        ))
        .with_state(app)
}

// ---------- Live changes (D-192) ----------

/// Requests that read, or only sign in: they wake no one.
fn reads_only(path: &str) -> bool {
    matches!(
        path,
        "/v1/hello"
            | "/v1/moved"
            | "/v1/health"
            | "/v1/invite-info"
            | "/v1/challenge"
            | "/v1/session"
            | "/v1/access/check"
            | "/v1/state"
            | "/v1/wait"
            | "/v1/pull"
            | "/v1/log/query"
            | "/v1/log/verify"
            | "/v1/me/devices"
            | "/v1/versions"
            | "/v1/backup"
            | "/v1/pieces"
            | "/v1/storage"
            | "/v1/logs"
            | "/v1/stack/index"
            | "/v1/stack/get"
            | "/v1/storage/file"
            | "/v1/storage/folders"
            | "/v1/sending/test"
            | "/v1/counters"
            // Kept aside until the re-encryption itself: nothing changes for anyone.
            | "/v1/spaces/rekey-rows"
    ) || path.starts_with("/cal/")
}

/// Every write that went through raises `App::changes`: the members' apps waiting on
/// `/v1/wait` sync at once instead of within 30 s.
async fn changes(
    State(app): State<Arc<App>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let write = req.method() == axum::http::Method::POST && !reads_only(req.uri().path());
    let res = next.run(req).await;
    if write && res.status().is_success() {
        app.changes.send_modify(|n| *n += 1);
    }
    res
}

#[derive(serde::Deserialize)]
struct WaitQuery {
    #[serde(default)]
    since: u64,
    #[serde(default)]
    run: u64,
}

/// Answers when a write happened after `since` (of the run `run`), or after 25 s with nothing.
async fn wait(
    State(app): State<Arc<App>>,
    caller: Caller,
    axum::extract::Query(q): axum::extract::Query<WaitQuery>,
) -> Res<Live> {
    let _ = &caller;
    let run = *RUN;
    let mut rx = app.changes.subscribe();
    if q.run == run && *rx.borrow_and_update() <= q.since {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(25), rx.changed()).await;
    }
    let seq = *rx.borrow();
    Ok(Json(Live { seq, run }))
}

/// This server's start, told with each count (a restart counts from 0 again).
static RUN: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1)
});

// ---------- Move (D-181) ----------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct Moved {
    /// `host:port` of the new place, or nothing.
    pub to: Option<String>,
}

/// Where the organization lives now (asked by an app this place turned away).
async fn moved(State(app): State<Arc<App>>) -> Json<Moved> {
    Json(Moved {
        to: app.moved.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    })
}

/// The Super Admin moves the organization (its copy already answers at `to`): from now on this
/// place only says where it went.
async fn move_out(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Moved>,
) -> Res<Moved> {
    caller.full()?;
    if !caller.role.is_super() {
        return Err(ApiErr::forbidden("Only an Admin moves the organization."));
    }
    let to = req
        .to
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    let Some(to) = to else {
        return Err(ApiErr::bad("Where to?"));
    };
    {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        db::meta_set(&conn, crate::MOVED_TO, to.as_bytes())?;
    }
    *app.moved.lock().unwrap_or_else(|e| e.into_inner()) = Some(to.clone());
    Ok(Json(Moved { to: Some(to) }))
}

/// 0.5.5 (Cleis D-300): the Super Admin who sent everyone here notes the move on this new
/// place: every Super Admin sees who has followed, from any computer, until the old place's
/// last day (mockup 90).
async fn moved_in(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::MovedIn>,
) -> Res<seamline_proto::org::MovedIn> {
    caller.full()?;
    if !caller.role.is_super() {
        return Err(ApiErr::forbidden("Only an Admin moves the organization."));
    }
    if req.from.trim().is_empty() || req.at <= 0 {
        return Err(ApiErr::bad("Where from, and when?"));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    db::meta_set_json(&conn, "moved_in", &req)?;
    Ok(Json(req))
}

/// Once moved, every request but `/v1/hello` and `/v1/moved` is turned away (410, `moved`, the
/// new address as its message): nothing is written here any more.
async fn moved_guard(
    State(app): State<Arc<App>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // 0.5.5: while the data folder is copied elsewhere, nothing is written (it would be lost).
    if req.method() == axum::http::Method::POST
        && !reads_only(req.uri().path())
        && app
            .relocating
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    {
        return ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            "relocating",
            "The server is moving its data: try again in a moment".into(),
            None,
        )
        .into_response();
    }
    let to = app.moved.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match to {
        Some(to) if !matches!(req.uri().path(), "/v1/hello" | "/v1/moved") => {
            ApiErr(StatusCode::GONE, "moved", to, None).into_response()
        }
        _ => next.run(req).await,
    }
}

// ---------- Members ----------

struct Member {
    id: MemberId,
    name: String,
    email: String,
    role: String,
    account_public: [u8; 32],
    verify_key: [u8; 32],
    export: bool,
    totp: Option<String>,
    totp_pending: Option<String>,
    totp_last: i64,
    last_sign_in: Option<i64>,
    last_device: String,
    revoked: Option<i64>,
    factor: Option<Method>,
    factor_target: Option<String>,
    pin_fails: u32,
}

const MEMBER_COLS: &str = "id, name, email, role, account_public, verify_key, export, totp, totp_pending, totp_last, last_sign_in, last_device, revoked, factor, factor_target, pin_fails";

fn method_key(m: Method) -> String {
    serde_json::to_value(m)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn method_from(s: &str) -> Option<Method> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
}

fn member_from(r: &rusqlite::Row) -> rusqlite::Result<Member> {
    let id: String = r.get(0)?;
    let key = |i: usize| -> rusqlite::Result<[u8; 32]> {
        let v: Vec<u8> = r.get(i)?;
        Ok(v.try_into().unwrap_or([0; 32]))
    };
    Ok(Member {
        id: MemberId(id.parse().unwrap_or_default()),
        name: r.get(1)?,
        email: r.get(2)?,
        role: r.get(3)?,
        account_public: key(4)?,
        verify_key: key(5)?,
        export: r.get::<_, i64>(6)? != 0,
        totp: r.get(7)?,
        totp_pending: r.get(8)?,
        totp_last: r.get(9)?,
        last_sign_in: r.get(10)?,
        last_device: r.get(11)?,
        revoked: r.get(12)?,
        factor: r
            .get::<_, Option<String>>(13)?
            .and_then(|s| method_from(&s)),
        factor_target: r.get(14)?,
        pin_fails: r.get(15)?,
    })
}

fn member_of(conn: &Connection, id: MemberId) -> rusqlite::Result<Option<Member>> {
    member(conn, id)
}

fn member(conn: &Connection, id: MemberId) -> rusqlite::Result<Option<Member>> {
    conn.query_row(
        &format!("SELECT {MEMBER_COLS} FROM members WHERE id = ?1"),
        [id.to_string()],
        member_from,
    )
    .optional()
}

fn members(conn: &Connection) -> rusqlite::Result<Vec<Member>> {
    let mut st = conn.prepare(&format!(
        "SELECT {MEMBER_COLS} FROM members WHERE revoked IS NULL ORDER BY created"
    ))?;
    st.query_map([], member_from)?.collect()
}

fn role_of(conn: &Connection, id: &str) -> Role {
    db::roles(conn)
        .into_iter()
        .find(|r| r.id == id)
        .unwrap_or(Role {
            id: id.into(),
            name: id.into(),
            perms: BTreeSet::new(),
        })
}

fn spaces_of(conn: &Connection, member: MemberId) -> rusqlite::Result<Vec<SpaceId>> {
    let mut st = conn.prepare("SELECT space FROM access WHERE member = ?1 ORDER BY space")?;
    st.query_map([member.to_string()], |r| r.get::<_, String>(0))?
        .map(|s| s.map(|s| SpaceId(s.parse().unwrap_or_default())))
        .collect()
}

/// The spaces where `member` may do less than the role allows (D-101).
fn limits_of(
    conn: &Connection,
    member: MemberId,
) -> rusqlite::Result<std::collections::BTreeMap<SpaceId, SpaceLimit>> {
    let mut st = conn.prepare(
        "SELECT space, no_edit, no_show FROM access WHERE member = ?1 AND (no_edit != 0 OR no_show != 0)",
    )?;
    st.query_map([member.to_string()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? != 0,
            r.get::<_, i64>(2)? != 0,
        ))
    })?
    .map(|x| {
        x.map(|(s, no_edit, no_show)| {
            (
                SpaceId(s.parse().unwrap_or_default()),
                SpaceLimit { no_edit, no_show },
            )
        })
    })
    .collect()
}

/// Whether `member` may not change items of `space` (D-101).
fn no_edit(conn: &Connection, space: SpaceId, member: MemberId) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT no_edit FROM access WHERE space = ?1 AND member = ?2",
            [space.to_string(), member.to_string()],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .is_some_and(|v| v != 0))
}

fn view(conn: &Connection, m: &Member) -> rusqlite::Result<MemberView> {
    Ok(MemberView {
        id: m.id,
        name: m.name.clone(),
        email: m.email.clone(),
        role: m.role.clone(),
        spaces: spaces_of(conn, m.id)?,
        two_fa: m.factor.is_some(),
        export: m.export || is_admin_role(&m.role),
        last_sign_in: m.last_sign_in,
        last_device: m.last_device.clone(),
        revoked: m.revoked.is_some(),
        account_public: m.account_public,
        verify_key: m.verify_key,
        factor: m.factor,
        pin_locked: pin_locked(&db::policy(conn), m.pin_fails),
        pin_reset: db::meta_json(conn, &format!("pin_reset:{}", m.id)),
        photo: db::meta_json(conn, &format!("photo:{}", m.id)),
        // Administrators: everything, everywhere.
        limits: if is_admin_role(&m.role) {
            Default::default()
        } else {
            limits_of(conn, m.id)?
        },
        devices: device_keys(conn, m.id)?.len() as u32,
        join_groups: conn
            .query_row(
                "SELECT groups FROM join_groups WHERE member = ?1",
                [m.id.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|g| serde_json::from_str(&g).ok())
            .unwrap_or_default(),
    })
}

/// A member's other computers' keys (D-193): `(account public key, verify key)`.
fn device_keys(conn: &Connection, member: MemberId) -> rusqlite::Result<Vec<([u8; 32], [u8; 32])>> {
    let mut st = conn
        .prepare("SELECT public, verify_key FROM member_keys WHERE member = ?1 ORDER BY added")?;
    st.query_map([member.to_string()], |r| {
        let a: Vec<u8> = r.get(0)?;
        let b: Vec<u8> = r.get(1)?;
        Ok((
            a.try_into().unwrap_or([0; 32]),
            b.try_into().unwrap_or([0; 32]),
        ))
    })?
    .collect()
}

/// A key already used by a member, first or other computer (a vault joins once).
fn key_known(conn: &Connection, public: &[u8; 32]) -> rusqlite::Result<bool> {
    // 21/12/2026: a removed member's vault may join again (a new member); its old line keeps
    // its history only.
    Ok(conn
        .prepare("SELECT 1 FROM members WHERE account_public = ?1 AND revoked IS NULL")?
        .exists([&public[..]])?
        || conn
            .prepare("SELECT 1 FROM member_keys WHERE public = ?1")?
            .exists([&public[..]])?)
}

/// 21/12/2026: a removed member's vault key, given back (its line keeps a key of its own, never
/// a vault's), so that vault can join again. Sign-in goes by member id: a removed member's app is
/// still told it was removed.
pub(crate) fn free_revoked_key(conn: &Connection, public: &[u8]) -> rusqlite::Result<()> {
    let ids: Vec<String> = conn
        .prepare("SELECT id FROM members WHERE account_public = ?1 AND revoked IS NOT NULL")?
        .query_map([public], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for id in ids {
        let stone = sha256(format!("seamline/revoked/{id}").as_bytes());
        conn.execute(
            "UPDATE members SET account_public = ?2 WHERE id = ?1",
            params![id, &stone[..]],
        )?;
    }
    Ok(())
}

/// Whether `key` is one of `member`'s other computers' keys (not its first).
fn other_key(conn: &Connection, member: MemberId, key: &[u8]) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM member_keys WHERE public = ?1 AND member = ?2")?
        .exists(params![key, member.to_string()])
}

fn supers(conn: &Connection) -> rusqlite::Result<usize> {
    Ok(members(conn)?
        .iter()
        .filter(|m| m.role == SUPER_ADMIN)
        .count())
}

/// The member a request comes from.
pub struct Caller {
    pub id: MemberId,
    pub role: Role,
    pub device: String,
    pub setup_only: bool,
    /// The key the session was opened with, when it is one of the member's other computers
    /// (D-193): the space and admin keys it is given are wrapped to it.
    pub key: Option<[u8; 32]>,
}

impl Caller {
    pub(crate) fn full(&self) -> Result<(), ApiErr> {
        if self.setup_only {
            Err(ApiErr(
                StatusCode::FORBIDDEN,
                "setup_code",
                "Set up your verification code first.".into(),
                None,
            ))
        } else {
            Ok(())
        }
    }

    pub(crate) fn can(&self, p: Perm) -> Result<(), ApiErr> {
        self.full()?;
        if self.role.can(p) {
            Ok(())
        } else {
            Err(ApiErr::forbidden("Your role does not allow this."))
        }
    }

    pub(crate) fn event(&self, action: Action) -> Event {
        Event {
            seq: 0,
            at: now(),
            member: Some(self.id),
            device: self.device.clone(),
            action,
            space: None,
            item: None,
            detail: None,
            note: String::new(),
        }
    }
}

impl FromRequestParts<Arc<App>> for Caller {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, ApiErr> {
        gone(&app.db.lock().unwrap_or_else(|e| e.into_inner()))?;
        // D-78: an operation replayed from a shared folder is the member who signed it.
        if let Some((member, device)) = crate::local::replaying() {
            let id =
                member.ok_or_else(|| ApiErr::unauthorized("unauthorized", "Sign in again."))?;
            let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
            let m = member_of(&conn, id)?
                .filter(|m| m.revoked.is_none())
                .ok_or_else(|| {
                    ApiErr::unauthorized(
                        "revoked",
                        "This account was removed from the organization.",
                    )
                })?;
            return Ok(Caller {
                id,
                role: role_of(&conn, &m.role),
                device,
                setup_only: false,
                key: None,
            });
        }
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| ApiErr::unauthorized("unauthorized", "Sign in again."))?;
        let hash = sha256(token.as_bytes());
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        #[allow(clippy::type_complexity)]
        let found: Option<(String, String, i64, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT s.member, s.device, s.setup_only, s.public FROM sessions s JOIN members m ON m.id = s.member
                 WHERE s.token_hash = ?1 AND s.expires > ?2 AND m.revoked IS NULL
                   AND (s.public IS NULL OR s.public IN (SELECT public FROM member_keys))",
                params![&hash[..], now()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (member, device, setup_only, key) =
            found.ok_or_else(|| ApiErr::unauthorized("unauthorized", "Sign in again."))?;
        let key: Option<[u8; 32]> = key.and_then(|k| k.try_into().ok());
        conn.execute(
            "UPDATE sessions SET last = ?2 WHERE token_hash = ?1 AND last < ?2 - 60",
            params![&hash[..], now()],
        )?;
        let id = MemberId(member.parse().unwrap_or_default());
        // D-79: past "Ask again after", the PIN is asked again before anything else.
        if pin_due(&conn, id, &device, now())? {
            let rule = db::policy(&conn).access;
            return Err(ApiErr::access("pin_required", asked(&rule), &rule));
        }
        let role_id: String =
            conn.query_row("SELECT role FROM members WHERE id = ?1", [&member], |r| {
                r.get(0)
            })?;
        Ok(Caller {
            id,
            role: role_of(&conn, &role_id),
            device,
            setup_only: setup_only != 0,
            key,
        })
    }
}

// ---------- Spaces ----------

fn space_exists(conn: &Connection, s: SpaceId) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM spaces WHERE id = ?1")?
        .exists([s.to_string()])
}

/// The member was given the space and holds its key.
fn has_key(conn: &Connection, s: SpaceId, m: MemberId) -> rusqlite::Result<bool> {
    Ok(conn
        .prepare("SELECT 1 FROM access WHERE space = ?1 AND member = ?2 AND wrapped IS NOT NULL")?
        .exists([s.to_string(), m.to_string()])?
        // D-193: or one of the member's other computers holds it.
        || conn
            .prepare(
                "SELECT 1 FROM key_access k JOIN member_keys d ON d.public = k.public
                 JOIN access a ON a.space = k.space AND a.member = d.member
                 WHERE k.space = ?1 AND d.member = ?2",
            )?
            .exists([s.to_string(), m.to_string()])?)
}

/// Keeps a key wrapped to one of `member`'s other computers (D-193) in `table` (`key_admin`,
/// `key_super`); false when `key` is not one of theirs or a copy is already there.
fn keep_other(
    conn: &Connection,
    table: &str,
    member: MemberId,
    key: &[u8],
    wrapped: &[u8],
) -> rusqlite::Result<bool> {
    Ok(other_key(conn, member, key)?
        && conn.execute(
            &format!("INSERT OR IGNORE INTO {table}(public, wrapped) VALUES (?1, ?2)"),
            params![key, wrapped],
        )? == 1)
}

/// The key a wrap is for, when it is another computer's (not the member's first).
fn wrap_other<'a>(conn: &Connection, w: &'a Wrap) -> rusqlite::Result<Option<&'a [u8]>> {
    let Some(k) = w.key.as_deref() else {
        return Ok(None);
    };
    let first: Option<Vec<u8>> = conn
        .query_row(
            "SELECT account_public FROM members WHERE id = ?1",
            [w.member.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    Ok((first.as_deref() != Some(k)).then_some(k))
}

fn in_space(conn: &Connection, s: SpaceId, m: MemberId) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM access WHERE space = ?1 AND member = ?2")?
        .exists([s.to_string(), m.to_string()])
}

fn key_gen(conn: &Connection, s: SpaceId) -> rusqlite::Result<Option<u32>> {
    conn.query_row(
        "SELECT key_gen FROM spaces WHERE id = ?1",
        [s.to_string()],
        |r| r.get(0),
    )
    .optional()
}

fn is_reserved(conn: &Connection, s: SpaceId) -> rusqlite::Result<bool> {
    conn.prepare("SELECT 1 FROM spaces WHERE id = ?1 AND reserved = 1")?
        .exists([s.to_string()])
}

/// The owner of a reserved space (D-207): the Super Admin who made or reserved it, while still
/// a Super Admin with access to it. `None`: every Super Admin has the rights.
fn owner_of(conn: &Connection, s: SpaceId) -> rusqlite::Result<Option<MemberId>> {
    let owner: Option<String> = conn
        .query_row(
            "SELECT owner FROM spaces WHERE id = ?1 AND reserved = 1",
            [s.to_string()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let Some(id) = owner.and_then(|o| o.parse().ok()).map(MemberId) else {
        return Ok(None);
    };
    let still = member(conn, id)?.is_some_and(|m| m.revoked.is_none() && m.role == SUPER_ADMIN)
        && in_space(conn, s, id)?;
    Ok(still.then_some(id))
}

/// A reserved space is changed by a Super Admin only (D-61), and only by its owner while it
/// has one (D-207: another Super Admin cannot add themselves to it).
fn guard_reserved(conn: &Connection, caller: &Caller, s: SpaceId) -> Result<(), ApiErr> {
    if !is_reserved(conn, s)? {
        return Ok(());
    }
    if !caller.role.can(Perm::Admins) {
        return Err(ApiErr::forbidden(
            "This space is reserved to its members and the Admins.",
        ));
    }
    match owner_of(conn, s)? {
        Some(o) if o != caller.id => Err(ApiErr::forbidden(
            "This reserved space belongs to another Admin.",
        )),
        _ => Ok(()),
    }
}

/// An invitation for an admin role or a reserved space is renewed, revoked or seen by a Super
/// Admin only, as it is made (audit S-1).
fn sensitive_invite(conn: &Connection, id: &str) -> Result<Option<bool>, ApiErr> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT role, spaces FROM invites WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((role, spaces)) = row else {
        return Ok(None);
    };
    let spaces: Vec<SpaceId> = serde_json::from_str(&spaces).unwrap_or_default();
    let mut reserved = false;
    for s in spaces {
        reserved |= is_reserved(conn, s)?;
    }
    Ok(Some(is_admin_role(&role) || reserved))
}

fn guard_invite(conn: &Connection, caller: &Caller, id: &str) -> Result<(), ApiErr> {
    match sensitive_invite(conn, id)? {
        None => Err(ApiErr::not_found("No such invitation.")),
        Some(true) if !caller.role.can(Perm::Admins) => {
            Err(ApiErr::forbidden("Only an Admin changes this invitation."))
        }
        Some(_) => Ok(()),
    }
}

fn mode_str(m: SpaceMode) -> &'static str {
    match m {
        SpaceMode::Standard => "standard",
        SpaceMode::EndToEnd => "end_to_end",
    }
}

fn org_info(conn: &Connection, cert: &[u8; 32]) -> rusqlite::Result<OrgInfo> {
    let id = db::meta_get(conn, "org_id")?
        .and_then(|b| Uuid::from_slice(&b).ok())
        .unwrap_or_default();
    Ok(OrgInfo {
        id,
        name: String::from_utf8(db::meta_get(conn, "org_name")?.unwrap_or_default())
            .unwrap_or_default(),
        cert: *cert,
        next_cert: db::meta_get(conn, "next_cert")?.map(|c| sha256(&c).to_vec()),
        org_public: db::meta_get(conn, "org_public")?,
        recovery_public: db::meta_get(conn, "recovery_public")?,
        recovery_saved: db::meta_json(conn, "recovery_saved"),
        super_public: db::meta_get(conn, "super_public")?,
        logo: db::meta_get(conn, "logo")?,
    })
}

/// The organization was deleted by its Super Admin (D-98): every request gets this.
fn gone(conn: &Connection) -> Result<(), ApiErr> {
    if db::meta_get(conn, "deleted")?.is_some() {
        return Err(ApiErr(
            axum::http::StatusCode::GONE,
            "deleted",
            "This organization was deleted.".into(),
            None,
        ));
    }
    Ok(())
}

// ---------- Sign-in ----------

/// For monitoring: answers while the database answers.
async fn health(State(app): State<Arc<App>>) -> Result<Json<serde_json::Value>, ApiErr> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM members WHERE revoked IS NULL",
        [],
        |r| r.get(0),
    )?;
    Ok(Json(serde_json::json!({ "ok": true, "members": n })))
}

async fn hello(State(app): State<Arc<App>>, headers: axum::http::HeaderMap) -> Json<Hello> {
    let port = crate::addresses::port_of(host_of(&headers));
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    Json(Hello {
        name: String::from_utf8(
            db::meta_get(&conn, "org_name")
                .ok()
                .flatten()
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        version: env!("CARGO_PKG_VERSION").into(),
        // Those a member may set up now: carried out by this server and allowed by the policy.
        methods: {
            let policy = db::policy(&conn);
            app.config()
                .methods()
                .into_iter()
                .filter(|m| policy.methods.contains(m))
                .collect()
        },
        providers: providers(&app),
        addresses: crate::addresses::given(&app.config(), port)
            .into_iter()
            .map(|a| format!("{a}{}", app.prefix))
            .collect(),
    })
}

fn host_of(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
}

/// Mockup 62b (D-200): the server's addresses, as its admins see them.
async fn server_addresses(
    State(app): State<Arc<App>>,
    caller: Caller,
    headers: axum::http::HeaderMap,
) -> Res<ServerAddresses> {
    caller.can(Perm::Admins)?;
    let port = crate::addresses::port_of(host_of(&headers));
    Ok(Json(crate::addresses::view(&app.config(), port)))
}

async fn set_server_addresses(
    State(app): State<Arc<App>>,
    caller: Caller,
    headers: axum::http::HeaderMap,
    Json(req): Json<SetAddresses>,
) -> Res<ServerAddresses> {
    caller.can(Perm::Admins)?;
    if crate::local::replaying().is_some() {
        return Err(ApiErr::bad("A shared folder has no address."));
    }
    let added: Vec<String> = req
        .added
        .iter()
        .map(|a| a.trim().to_owned())
        .filter(|a| !a.is_empty())
        .collect();
    if added
        .iter()
        .any(|a| a.contains(['/', ' ', '@']) || a.len() > 253)
    {
        return Err(ApiErr::bad(
            "An address is a name or an IP, with its port or not.",
        ));
    }
    app.set_sending(|c| {
        c.addresses.off = req.off.clone();
        c.addresses.added = added;
    })
    .map_err(|e| ApiErr::bad(&e))?;
    let port = crate::addresses::port_of(host_of(&headers));
    Ok(Json(crate::addresses::view(&app.config(), port)))
}

/// Identity providers the apps may sign in with.
fn providers(app: &App) -> Vec<Provider> {
    app.config()
        .oidc
        .iter()
        .filter_map(|p| {
            Some(Provider {
                method: crate::oidc::method_of(p)?,
                issuer: crate::oidc::reach(&p.issuer),
                client_id: p.client_id.clone(),
                client_secret: p.client_secret.clone(),
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub fn create_invite(
    conn: &Connection,
    cert: &[u8; 32],
    name: &str,
    email: &str,
    role: &str,
    spaces: &[SpaceId],
    created_by: Option<MemberId>,
    at: i64,
    secret: Option<&InviteSecret>,
) -> rusqlite::Result<(Uuid, String)> {
    let token: [u8; 10] = random_bytes().expect("random");
    let id = crate::local::uuid();
    let (hash, proof) = match secret {
        Some(s) => (s.token_hash, s.proof_key),
        None => (
            sha256(&token),
            crate::local::invite_proof(&token).verifying_key().0,
        ),
    };
    conn.execute(
        "INSERT INTO invites(id, token_hash, name, email, role, spaces, created, expires, created_by, proof_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            id.to_string(),
            &hash[..],
            name,
            email,
            role,
            serde_json::to_string(spaces).expect("ids"),
            at,
            at + INVITE_DAYS * 86_400,
            created_by.map(|m| m.to_string()),
            &proof[..]
        ],
    )?;
    Ok((id, crate::code_for(token, cert)))
}

fn throttle(app: &App, peer: &Peer, failed: bool) -> Result<(), ApiErr> {
    if app.too_many_failures(peer.0.ip(), failed) {
        Err(ApiErr(
            StatusCode::TOO_MANY_REQUESTS,
            "throttled",
            "Too many attempts. Wait a few minutes.".into(),
            None,
        ))
    } else {
        Ok(())
    }
}

async fn invite_info(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Json(req): Json<InviteLookup>,
) -> Res<InviteInfo> {
    throttle(&app, &peer, false)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let found: Option<(String, String)> = conn
        .query_row(
            "SELECT name, email FROM invites WHERE token_hash = ?1 AND expires > ?2",
            params![&sha256(&req.token)[..], now()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((name, email)) = found else {
        drop(conn);
        throttle(&app, &peer, true)?;
        return Err(ApiErr::unauthorized(
            "expired",
            "This invitation code is not valid any more.",
        ));
    };
    Ok(Json(InviteInfo {
        org: String::from_utf8(db::meta_get(&conn, "org_name")?.unwrap_or_default())
            .unwrap_or_default(),
        name,
        email,
    }))
}

async fn join(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Json(req): Json<JoinRequest>,
) -> Res<JoinReply> {
    throttle(&app, &peer, false)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    #[allow(clippy::type_complexity)]
    let invite: Option<(
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = if req.token.is_empty() {
        // Shared folder (D-78): the code proven by a signature, never shown to the folder.
        let proof: [u8; 64] = req.proof.as_slice().try_into().unwrap_or([0; 64]);
        let mut st = conn.prepare(
            "SELECT id, name, email, role, spaces, created_by, proof_key, member, groups FROM invites WHERE expires > ?1 AND proof_key IS NOT NULL",
        )?;
        let rows: Vec<_> = st
            .query_map([t], |r| {
                Ok((
                    (
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(7)?,
                        r.get(8)?,
                    ),
                    r.get::<_, Vec<u8>>(6)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        rows.into_iter()
            .find(|(_, key)| {
                key.as_slice().try_into().is_ok_and(|k: [u8; 32]| {
                    verify(
                        &VerifyingKey(k),
                        crate::local::INVITE_PROOF_DOMAIN,
                        &req.account_public,
                        &proof,
                    )
                    .is_ok()
                })
            })
            .map(|(i, _)| i)
    } else {
        conn.query_row(
            "SELECT id, name, email, role, spaces, created_by, member, groups FROM invites WHERE token_hash = ?1 AND expires > ?2",
            params![&sha256(&req.token)[..], t],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()?
    };
    let Some((invite_id, name, email, role, spaces, created_by, for_member, groups)) = invite
    else {
        drop(conn);
        throttle(&app, &peer, true)?;
        return Err(ApiErr::unauthorized(
            "expired",
            "This invitation code is not valid any more.",
        ));
    };
    if verify(
        &VerifyingKey(req.verify_key),
        JOIN_DOMAIN,
        &req.signed_bytes(),
        &req.signature,
    )
    .is_err()
    {
        return Err(ApiErr::bad("Signature does not match."));
    }
    // D-193: a device code adds this computer's keys to the member it names.
    if let Some(of) = for_member {
        let of = MemberId(of.parse().unwrap_or_default());
        let Some(m) = member(&conn, of)?.filter(|m| m.revoked.is_none()) else {
            return Err(ApiErr::unauthorized(
                "expired",
                "This invitation code is not valid any more.",
            ));
        };
        if key_known(&conn, &req.account_public)? {
            return Err(ApiErr::bad(
                "This vault already belongs to the organization.",
            ));
        }
        let tx = conn.unchecked_transaction()?;
        free_revoked_key(&conn, &req.account_public[..])?;
        conn.execute(
            "INSERT INTO member_keys(public, member, verify_key, device, added) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&req.account_public[..], m.id.to_string(), &req.verify_key[..], req.device, t],
        )?;
        conn.execute("DELETE FROM invites WHERE id = ?1", [invite_id])?;
        app.record(
            &conn,
            Event {
                seq: 0,
                at: t,
                member: Some(m.id),
                device: req.device.clone(),
                action: Action::Joined,
                space: None,
                item: None,
                detail: None,
                note: format!("{}: another computer", m.name),
            },
        )?;
        tx.commit()?;
        return Ok(Json(JoinReply {
            member: m.id,
            org: org_info(&conn, &app.cert)?,
        }));
    }
    let name = if name.trim().is_empty() {
        req.name.trim().to_owned()
    } else {
        name
    };
    let email = if email.trim().is_empty() {
        req.email.trim().to_owned()
    } else {
        email
    };
    if name.is_empty() {
        return Err(ApiErr::bad("Enter your name."));
    }
    if key_known(&conn, &req.account_public)? {
        crate::serverlog::note(
            &conn,
            "warning",
            "Join",
            "Invitation refused: this vault already belongs to the organization",
            &email,
            &name,
        );
        return Err(ApiErr::bad(
            "This vault already belongs to the organization.",
        ));
    }
    let id = MemberId(crate::local::uuid_v7());
    let tx = conn.unchecked_transaction()?;
    free_revoked_key(&conn, &req.account_public[..])?;
    conn.execute(
        "INSERT INTO members(id, name, email, role, account_public, verify_key, created, last_device) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![id.to_string(), name, email, role, &req.account_public[..], &req.verify_key[..], t, req.device],
    )?;
    let spaces: Vec<SpaceId> = serde_json::from_str(&spaces).unwrap_or_default();
    for s in spaces {
        if space_exists(&conn, s)? {
            conn.execute(
                "INSERT OR IGNORE INTO access(space, member, granted_by) VALUES (?1, ?2, ?3)",
                params![s.to_string(), id.to_string(), created_by],
            )?;
        }
    }
    // Mockup 58a: the groups the invitation named wait for an admin's app.
    if let Some(g) = groups.filter(|g| g != "[]" && !g.is_empty()) {
        conn.execute(
            "INSERT OR REPLACE INTO join_groups(member, groups) VALUES (?1, ?2)",
            params![id.to_string(), g],
        )?;
    }
    conn.execute("DELETE FROM invites WHERE id = ?1", [invite_id])?;
    app.record(
        &conn,
        Event {
            seq: 0,
            at: t,
            member: Some(id),
            device: req.device.clone(),
            action: Action::Joined,
            space: None,
            item: None,
            detail: None,
            note: name.clone(),
        },
    )?;
    tx.commit()?;
    Ok(Json(JoinReply {
        member: id,
        org: org_info(&conn, &app.cert)?,
    }))
}

async fn challenge(State(app): State<Arc<App>>) -> Res<Challenge> {
    let nonce: [u8; 32] = random_bytes().map_err(|_| ApiErr::bad("random"))?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    gone(&conn)?;
    conn.execute("DELETE FROM challenges WHERE expires < ?1", [now()])?;
    conn.execute(
        "INSERT INTO challenges(nonce, expires) VALUES (?1, ?2)",
        params![&nonce[..], now() + 60],
    )?;
    Ok(Json(Challenge {
        nonce: nonce.to_vec(),
    }))
}

/// Checks a 6-digit code against `secret`, refusing a code already used (`last` time step).
fn check_code(secret: &str, code: &str, last: i64, t: i64) -> Option<i64> {
    let digits: String = code.chars().filter(char::is_ascii_digit).collect();
    let totp = seamline_proto::totp::Totp::from_base32(secret).ok()?;
    let step = t.div_euclid(30);
    [-1, 0, 1]
        .into_iter()
        .map(|d| step + d)
        .find(|s| *s > last && totp.code_at(s * 30) == digits)
}

fn random_token() -> Result<String, ApiErr> {
    let b: [u8; 32] = random_bytes().map_err(|_| ApiErr::bad("random"))?;
    Ok(hex(&b))
}

/// What a sign-in still needs once the signature is checked.
enum Next {
    /// Open the session; `checked`: a second step was passed now (the device may be remembered).
    Open(Box<Member>, bool),
    /// A code to send (or one sent less than a minute ago), then ask for it.
    Send(crate::delivery::To, Option<String>),
    /// An ID token to check against the member's identity account.
    Identity(Box<Member>, Method, String),
}

async fn session(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Json(req): Json<SessionRequest>,
) -> Res<SessionReply> {
    throttle(&app, &peer, false)?;
    gone(&app.db.lock().unwrap_or_else(|e| e.into_inner()))?;
    let t = now();
    let (m, checked) = match session_check(&app, &peer, &req, t)? {
        Next::Open(m, checked) => (m, checked),
        Next::Send(to, code) => {
            let shown = crate::delivery::masked(&to);
            if let Some(code) = code {
                send(&app, to, code, Some(&peer)).await?;
            }
            return Err(ApiErr::unauthorized(
                "code_sent",
                &format!("Enter the code sent to {shown}."),
            ));
        }
        Next::Identity(m, factor, token) => {
            let claims = check_identity(&app, factor, token).await?;
            if Some(claims.account()) != m.factor_target {
                throttle(&app, &peer, true)?;
                return Err(ApiErr::unauthorized(
                    "wrong_code",
                    "This is not the account set up for this organization.",
                ));
            }
            (m, true)
        }
    };
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let policy = db::policy(&conn);
    let mut remembered = None;
    if checked && policy.remember_days > 0 {
        let r = random_token()?;
        conn.execute("DELETE FROM remembered WHERE expires < ?1", [t])?;
        conn.execute(
            "INSERT INTO remembered(token_hash, member, expires, device) VALUES (?1, ?2, ?3, ?4)",
            params![
                &sha256(r.as_bytes())[..],
                m.id.to_string(),
                t + i64::from(policy.remember_days) * 86_400,
                req.device
            ],
        )?;
        remembered = Some(r);
    }
    let setup_only = policy.code_for_member(m.id) && m.factor.is_none();
    let token = random_token()?;
    conn.execute("DELETE FROM sessions WHERE expires < ?1", [t])?;
    conn.execute(
        "INSERT INTO sessions(token_hash, member, device, expires, setup_only, last, public) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![&sha256(token.as_bytes())[..], m.id.to_string(), req.device, t + SESSION_SECS, setup_only as i64, t, session_key(&m, &req)],
    )?;
    conn.execute(
        "UPDATE members SET last_sign_in = ?2, last_device = ?3 WHERE id = ?1",
        params![m.id.to_string(), t, req.device],
    )?;
    app.record(
        &conn,
        Event {
            seq: 0,
            at: t,
            member: Some(m.id),
            device: req.device.clone(),
            action: Action::SignedIn,
            space: None,
            item: None,
            detail: None,
            note: String::new(),
        },
    )?;
    Ok(Json(SessionReply {
        token,
        remembered,
        setup_code: setup_only,
    }))
}

/// The verify key a sign-in is checked with: the member's first, or the other computer's the
/// request names (D-193); `None`: a key the member does not have (any more).
fn signing_key(
    conn: &Connection,
    m: &Member,
    req: &SessionRequest,
) -> rusqlite::Result<Option<[u8; 32]>> {
    match req.key.as_deref() {
        None => Ok(Some(m.verify_key)),
        Some(k) if k == m.account_public => Ok(Some(m.verify_key)),
        Some(k) => conn
            .query_row(
                "SELECT verify_key FROM member_keys WHERE public = ?1 AND member = ?2",
                params![k, m.id.to_string()],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map(|v| v.and_then(|v| v.try_into().ok())),
    }
}

/// The session's key, kept when it is another computer's (D-193).
fn session_key(m: &Member, req: &SessionRequest) -> Option<Vec<u8>> {
    req.key
        .clone()
        .filter(|k| k.len() == 32 && k[..] != m.account_public[..])
}

/// Challenge, member and signature, then the second step as far as it goes without the network.
fn session_check(app: &App, peer: &Peer, req: &SessionRequest, t: i64) -> Result<Next, ApiErr> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if conn.execute(
        "DELETE FROM challenges WHERE nonce = ?1 AND expires >= ?2",
        params![&req.nonce[..], t],
    )? != 1
    {
        return Err(ApiErr::unauthorized("expired", "Try again."));
    }
    let Some(m) = member(&conn, req.member)? else {
        return Err(ApiErr::unauthorized(
            "revoked",
            "This account is not part of the organization.",
        ));
    };
    if m.revoked.is_some() {
        crate::serverlog::note(
            &conn,
            "warning",
            "Sign-in",
            "A removed member tried to sign in",
            &req.device,
            &m.name,
        );
        return Err(ApiErr::unauthorized(
            "revoked",
            "This account was removed from the organization.",
        ));
    }
    // D-193: another computer of the member signs with its own key.
    let verify_key = match signing_key(&conn, &m, req)? {
        Some(k) => k,
        None => {
            throttle(app, peer, true)?;
            return Err(ApiErr::unauthorized(
                "revoked",
                "This computer is not part of the organization any more.",
            ));
        }
    };
    if verify(
        &VerifyingKey(verify_key),
        SIGN_IN_DOMAIN,
        &sign_in_message(&req.nonce, &app.cert),
        &req.signature,
    )
    .is_err()
    {
        throttle(app, peer, true)?;
        return Err(ApiErr::unauthorized("unauthorized", "Signature refused."));
    }
    pin_check(&conn, &m, &req.device, req.pin.as_deref(), t)?;
    // A factor by e-mail (retired 03/12/2026, D-195) counts as none: the member sets up
    // another method when the policy asks for one.
    let Some(factor) = m.factor.filter(|f| *f != Method::Email) else {
        return Ok(Next::Open(Box::new(m), false));
    };
    let known = match &req.remembered {
        Some(r) => conn
            .prepare(
                "SELECT 1 FROM remembered WHERE token_hash = ?1 AND member = ?2 AND expires > ?3",
            )?
            .exists(params![&sha256(r.as_bytes())[..], m.id.to_string(), t])?,
        None => false,
    };
    if known {
        return Ok(Next::Open(Box::new(m), false));
    }
    match factor {
        Method::AuthenticatorApp => {
            let Some(code) = &req.code else {
                return Err(ApiErr::unauthorized(
                    "code_required",
                    "Enter the code from your authenticator app.",
                ));
            };
            let secret = m.totp.clone().unwrap_or_default();
            let Some(step) = check_code(&secret, code, m.totp_last, t) else {
                throttle(app, peer, true)?;
                return Err(ApiErr::unauthorized("wrong_code", "Wrong code."));
            };
            conn.execute(
                "UPDATE members SET totp_last = ?2 WHERE id = ?1",
                params![m.id.to_string(), step],
            )?;
            Ok(Next::Open(Box::new(m), true))
        }
        Method::Email => Ok(Next::Open(Box::new(m), false)),
        Method::Sms => match &req.code {
            Some(code) => {
                if take_code(&conn, m.id, "sign_in", code)?.is_none() {
                    throttle(app, peer, true)?;
                    return Err(ApiErr::unauthorized("wrong_code", "Wrong code."));
                }
                Ok(Next::Open(Box::new(m), true))
            }
            None => {
                let to = crate::delivery::To::Phone(m.factor_target.clone().unwrap_or_default());
                let fresh = new_code(&conn, m.id, "sign_in", factor, &to)?;
                Ok(Next::Send(to, fresh))
            }
        },
        Method::Google | Method::Microsoft => match req.id_token.clone() {
            Some(token) => Ok(Next::Identity(Box::new(m), factor, token)),
            None => Err(ApiErr::unauthorized(
                if factor == Method::Google {
                    "identity_google"
                } else {
                    "identity_microsoft"
                },
                &format!("Sign in with your {}.", factor.label()),
            )),
        },
    }
}

const CODES_PER_DAY: i64 = 10;

/// A 6-digit code for `member`, kept hashed 10 minutes; `None` when one went out less than a
/// minute ago (no new message, the same code stays good).
fn new_code(
    conn: &Connection,
    member: MemberId,
    purpose: &str,
    method: Method,
    to: &crate::delivery::To,
) -> Result<Option<String>, ApiErr> {
    let t = now();
    let target = match to {
        crate::delivery::To::Phone(e) => e.clone(),
    };
    let recent = conn
        .prepare("SELECT 1 FROM codes WHERE member = ?1 AND purpose = ?2 AND target = ?3 AND sent > ?4 AND expires > ?5")?
        .exists(params![member.to_string(), purpose, target, t - 60, t])?;
    if recent {
        return Ok(None);
    }
    // Audit S-16: at most 10 messages a day for one member (an e-mail or SMS costs).
    conn.execute("DELETE FROM code_sends WHERE at < ?1", [t - 86_400])?;
    let sent: i64 = conn.query_row(
        "SELECT COUNT(*) FROM code_sends WHERE member = ?1",
        [member.to_string()],
        |r| r.get(0),
    )?;
    if sent >= CODES_PER_DAY {
        return Err(ApiErr(
            StatusCode::TOO_MANY_REQUESTS,
            "throttled",
            "Too many codes sent today. Try again tomorrow or ask an administrator.".into(),
            None,
        ));
    }
    conn.execute(
        "INSERT INTO code_sends(member, at) VALUES (?1, ?2)",
        params![member.to_string(), t],
    )?;
    let n: [u8; 4] = random_bytes().map_err(|_| ApiErr::bad("random"))?;
    let code = format!("{:06}", u32::from_le_bytes(n) % 1_000_000);
    conn.execute(
        "INSERT OR REPLACE INTO codes(member, purpose, method, target, hash, expires, tries, sent) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
        params![member.to_string(), purpose, method_key(method), target, &sha256(code.as_bytes())[..], t + 600, t],
    )?;
    Ok(Some(code))
}

/// Uses up a code; returns its method and target. Five wrong tries cancel it.
fn take_code(
    conn: &Connection,
    member: MemberId,
    purpose: &str,
    code: &str,
) -> Result<Option<(Method, String)>, ApiErr> {
    let digits: String = code.chars().filter(char::is_ascii_digit).collect();
    let row: Option<(String, String, Vec<u8>)> = conn
        .query_row(
            "SELECT method, target, hash FROM codes WHERE member = ?1 AND purpose = ?2 AND expires > ?3 AND tries < 5",
            params![member.to_string(), purpose, now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((method, target, hash)) = row else {
        return Ok(None);
    };
    use subtle::ConstantTimeEq;
    if !bool::from(hash.ct_eq(&sha256(digits.as_bytes())[..])) {
        conn.execute(
            "UPDATE codes SET tries = tries + 1 WHERE member = ?1",
            [member.to_string()],
        )?;
        return Ok(None);
    }
    conn.execute("DELETE FROM codes WHERE member = ?1", [member.to_string()])?;
    Ok(method_from(&method).map(|m| (m, target)))
}

/// Sends a code off the request thread.
async fn send(
    app: &Arc<App>,
    to: crate::delivery::To,
    code: String,
    from: Option<&Peer>,
) -> Result<(), ApiErr> {
    let a = app.clone();
    let _ = from;
    tokio::task::spawn_blocking(move || a.deliver(&to, &code))
        .await
        .map_err(|_| ApiErr::bad("delivery"))?
        .map_err(|e| {
            eprintln!("{e}");
            ApiErr(StatusCode::BAD_GATEWAY, "delivery", e, None)
        })
}

/// Checks an identity provider's ID token (fetching its keys if needed) and uses it up.
async fn check_identity(
    app: &Arc<App>,
    method: Method,
    token: String,
) -> Result<crate::oidc::Claims, ApiErr> {
    let provider =
        app.config().provider(method).cloned().ok_or_else(|| {
            ApiErr::bad(&format!("{} is not set up on the server.", method.label()))
        })?;
    let a = app.clone();
    let tok = token.clone();
    let claims =
        tokio::task::spawn_blocking(move || crate::oidc::verify(&provider, &tok, now(), &a.keys))
            .await
            .map_err(|_| ApiErr::bad("identity"))?
            .map_err(|e| ApiErr::unauthorized("wrong_code", &format!("Sign-in refused: {e}.")))?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    conn.execute("DELETE FROM used_tokens WHERE expires < ?1", [now()])?;
    if conn.execute(
        "INSERT OR IGNORE INTO used_tokens(hash, expires) VALUES (?1, ?2)",
        params![&sha256(token.as_bytes())[..], claims.exp + 60],
    )? != 1
    {
        return Err(ApiErr::unauthorized(
            "wrong_code",
            "This sign-in was used already.",
        ));
    }
    Ok(claims)
}

fn method_allowed(app: &App, conn: &Connection, method: Method) -> Result<(), ApiErr> {
    if !app.config().methods().contains(&method) {
        return Err(ApiErr::bad(&format!(
            "{} is not set up on the server.",
            method.label()
        )));
    }
    let policy = db::policy(conn);
    if !policy.methods.contains(&method) {
        return Err(ApiErr::forbidden(
            "The security policy does not allow this method.",
        ));
    }
    Ok(())
}

async fn code_setup(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Option<CodeStart>>,
) -> Res<CodeSetup> {
    let req = req.unwrap_or(CodeStart {
        method: Method::AuthenticatorApp,
        target: String::new(),
    });
    if req.method.is_identity() {
        {
            let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
            method_allowed(&app, &conn, req.method)?;
        }
        let claims = check_identity(&app, req.method, req.target).await?;
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        set_factor(&app, &conn, &caller, req.method, Some(claims.account()))?;
        return Ok(Json(CodeSetup {
            secret: String::new(),
            sent_to: claims.address().to_owned(),
            done: true,
        }));
    }
    let (to, fresh) = {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        method_allowed(&app, &conn, req.method)?;
        if req.method == Method::AuthenticatorApp {
            let key: [u8; 20] = random_bytes().map_err(|_| ApiErr::bad("random"))?;
            let secret = data_encoding::BASE32_NOPAD.encode(&key);
            conn.execute(
                "UPDATE members SET totp_pending = ?2 WHERE id = ?1",
                params![caller.id.to_string(), secret],
            )?;
            conn.execute(
                "DELETE FROM codes WHERE member = ?1 AND purpose = 'setup'",
                [caller.id.to_string()],
            )?;
            return Ok(Json(CodeSetup {
                secret,
                sent_to: String::new(),
                done: false,
            }));
        }
        member(&conn, caller.id)?.ok_or_else(|| ApiErr::not_found("member"))?;
        let to = {
            let phone: String = req
                .target
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == '+')
                .collect();
            if phone.chars().filter(char::is_ascii_digit).count() < 8 {
                return Err(ApiErr::bad("Enter the phone number with its country code."));
            }
            crate::delivery::To::Phone(phone)
        };
        let fresh = new_code(&conn, caller.id, "setup", req.method, &to)?;
        (to, fresh)
    };
    if let Some(code) = fresh {
        send(&app, to.clone(), code, None).await?;
    }
    Ok(Json(CodeSetup {
        secret: String::new(),
        sent_to: crate::delivery::masked(&to),
        done: false,
    }))
}

/// Records the member's second step and lifts a set-up-only session.
fn set_factor(
    app: &App,
    conn: &Connection,
    caller: &Caller,
    method: Method,
    target: Option<String>,
) -> Result<(), ApiErr> {
    conn.execute(
        "UPDATE members SET factor = ?2, factor_target = ?3 WHERE id = ?1",
        params![caller.id.to_string(), method_key(method), target],
    )?;
    if method != Method::AuthenticatorApp {
        conn.execute(
            "UPDATE members SET totp = NULL, totp_pending = NULL WHERE id = ?1",
            [caller.id.to_string()],
        )?;
    }
    conn.execute(
        "UPDATE sessions SET setup_only = 0 WHERE member = ?1",
        [caller.id.to_string()],
    )?;
    let mut e = caller.event(Action::MemberChanged);
    e.note = format!("Second step set up: {}", method.label());
    app.record(conn, e)?;
    Ok(())
}

async fn code_confirm(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<CodeCheck>,
) -> Res<SessionReply> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let pending_code = conn
        .prepare("SELECT 1 FROM codes WHERE member = ?1 AND purpose = 'setup'")?
        .exists([caller.id.to_string()])?;
    if pending_code {
        let (method, target) = take_code(&conn, caller.id, "setup", &req.code)?
            .ok_or_else(|| ApiErr::unauthorized("wrong_code", "Wrong code."))?;
        let target = (method == Method::Sms).then_some(target);
        set_factor(&app, &conn, &caller, method, target)?;
    } else {
        let m = member(&conn, caller.id)?.ok_or_else(|| ApiErr::not_found("member"))?;
        let pending = m
            .totp_pending
            .ok_or_else(|| ApiErr::bad("Start the set-up again."))?;
        let step = check_code(&pending, &req.code, 0, now())
            .ok_or_else(|| ApiErr::unauthorized("wrong_code", "Wrong code."))?;
        conn.execute(
            "UPDATE members SET totp = totp_pending, totp_pending = NULL, totp_last = ?2 WHERE id = ?1",
            params![caller.id.to_string(), step],
        )?;
        set_factor(&app, &conn, &caller, Method::AuthenticatorApp, None)?;
    }
    Ok(Json(SessionReply {
        token: String::new(),
        remembered: None,
        setup_code: false,
    }))
}

/// A member lost the phone or the account of their second step (audit S-10): it is removed
/// with the devices remembered and the sessions; the next sign-in asks to set one up again
/// when the policy requires it. Sign-in rules right; a Super Admin's only by a Super Admin.
async fn reset_step(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Rules)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let id = MemberId(req.id);
    let m = member(&conn, id)?.ok_or_else(|| ApiErr::not_found("member"))?;
    if is_admin_role(&m.role) && !caller.role.can(Perm::Admins) {
        return Err(ApiErr::forbidden(
            "Only an Admin resets an admin's verification.",
        ));
    }
    conn.execute(
        "UPDATE members SET factor = NULL, factor_target = NULL, totp = NULL, totp_pending = NULL WHERE id = ?1",
        [id.to_string()],
    )?;
    end_sessions(&conn, id)?;
    let mut e = caller.event(Action::MemberChanged);
    e.note = format!("Two-step verification reset for {}", m.name);
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

// ---------- Accessing the organization (D-79, D-98) ----------

/// What the member is asked, for the `pin_*` refusals.
fn asked(rule: &seamline_proto::org::AccessRule) -> &'static str {
    match rule.with {
        seamline_proto::org::AccessWith::Pin => "Enter the organization's PIN.",
        _ => "Enter the organization's password.",
    }
}

fn pin_locked(policy: &Policy, fails: u32) -> bool {
    policy.access.has_secret() && policy.access.tries > 0 && fails >= policy.access.tries
}

/// The password or PIN is on and set, and this device has not given it recently enough. Windows
/// Hello is checked by the member's own computer (D-98).
fn pin_due(conn: &Connection, member: MemberId, device: &str, t: i64) -> Result<bool, ApiErr> {
    // Shared folder (D-78): no server to count wrong tries; each app asks and counts.
    if crate::local::replaying().is_some() {
        return Ok(false);
    }
    let policy = db::policy(conn);
    if !policy.access.has_secret() || db::meta_get(conn, "pin")?.is_none() {
        return Ok(false);
    }
    let ok = conn
        .prepare("SELECT 1 FROM pin_ok WHERE member = ?1 AND device = ?2 AND expires > ?3")?
        .exists(params![member.to_string(), device, t])?;
    Ok(!ok)
}

/// The password or PIN asked, checked, counted; a right one opens this device for "Ask again
/// after" hours. One given is always checked, even before it is due (the app asks again after
/// inactivity, D-98).
fn pin_check(
    conn: &Connection,
    m: &Member,
    device: &str,
    pin: Option<&str>,
    t: i64,
) -> Result<(), ApiErr> {
    if pin.is_none() && !pin_due(conn, m.id, device, t)? {
        return Ok(());
    }
    let policy = db::policy(conn);
    let rule = policy.access;
    let Some(stored) = db::meta_json::<seamline_proto::org::AccessSecret>(conn, "pin")
        .filter(|_| rule.has_secret() && crate::local::replaying().is_none())
    else {
        return Ok(());
    };
    if pin_locked(&policy, m.pin_fails) {
        return Err(ApiErr::access("pin_locked", LOCKED, &rule));
    }
    let Some(pin) = pin else {
        return Err(ApiErr::access("pin_required", asked(&rule), &rule));
    };
    if !(rule.accepts(pin) && crate::access_matches(&stored, pin)) {
        let fails = m.pin_fails + 1;
        conn.execute(
            "UPDATE members SET pin_fails = ?2 WHERE id = ?1",
            params![m.id.to_string(), fails],
        )?;
        if pin_locked(&policy, fails) {
            end_sessions(conn, m.id)?;
            return Err(ApiErr::access("pin_locked", LOCKED, &rule));
        }
        let left = rule.tries.saturating_sub(fails);
        let what = if rule.with == seamline_proto::org::AccessWith::Pin {
            "PIN"
        } else {
            "password"
        };
        return Err(ApiErr::access(
            "wrong_pin",
            &format!(
                "Wrong {what}. {left} {} left.",
                if left == 1 { "try" } else { "tries" }
            ),
            &rule,
        ));
    }
    conn.execute(
        "UPDATE members SET pin_fails = 0 WHERE id = ?1",
        [m.id.to_string()],
    )?;
    conn.execute(
        "INSERT INTO pin_ok(member, device, expires) VALUES (?1, ?2, ?3)
         ON CONFLICT(member, device) DO UPDATE SET expires = excluded.expires",
        params![m.id.to_string(), device, t + rule.again()],
    )?;
    Ok(())
}

const LOCKED: &str = "Too many wrong tries. Ask an admin to unlock your access.";

/// An admin sets the password or PIN: only its digest comes (D-98), every device is asked the
/// new one.
async fn set_access(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::AccessSecret>,
) -> Res<PushReply> {
    caller.can(Perm::Rules)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let hex_len = |v: &str, n: usize| {
        v.len() == n
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !hex_len(&req.salt, 32) || !hex_len(&req.hash, 64) || !req.params.meets_floor() {
        return Err(ApiErr::bad("Password or PIN unreadable."));
    }
    db::meta_set_json(&conn, "pin", &req)?;
    conn.execute("DELETE FROM pin_ok", [])?;
    // The one who set it is not asked it right away on this device.
    let again = db::policy(&conn).access.again();
    conn.execute(
        "INSERT INTO pin_ok(member, device, expires) VALUES (?1, ?2, ?3)",
        params![caller.id.to_string(), caller.device, now() + again],
    )?;
    let mut e = caller.event(Action::PolicyChanged);
    e.note = "Organization password or PIN changed".into();
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

/// A member types the password or PIN again (after inactivity, D-98): checked and counted as at
/// sign-in.
async fn check_access(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::AccessCheck>,
) -> Res<PushReply> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let m = member(&conn, caller.id)?.ok_or_else(|| ApiErr::not_found("member"))?;
    pin_check(&conn, &m, &caller.device, Some(&req.secret), now())?;
    Ok(Json(PushReply::default()))
}

/// Sets or removes the organization's logo (D-98).
async fn set_logo(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::LogoSet>,
) -> Res<PushReply> {
    caller.can(Perm::Rules)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    match &req.png {
        Some(png) if png.len() > seamline_proto::org::LOGO_MAX || !png.starts_with(b"\x89PNG") => {
            return Err(ApiErr::bad("The logo is a PNG of at most 96 KB."));
        }
        Some(png) => db::meta_set(&conn, "logo", png)?,
        None => db::meta_del(&conn, "logo")?,
    }
    let mut e = caller.event(Action::PolicyChanged);
    e.note = "Organization logo changed".into();
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

/// The Super Admin deletes the organization (D-98): everything the server holds is erased (its
/// backups too), and every request then answers `deleted`, so the members' apps forget it.
async fn delete_org(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::OrgDelete>,
) -> Res<PushReply> {
    caller.full()?;
    if !caller.role.is_super() {
        return Err(ApiErr::forbidden("Only an Admin deletes the organization."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let name =
        String::from_utf8(db::meta_get(&conn, "org_name")?.unwrap_or_default()).unwrap_or_default();
    if req.name.trim() != name.trim() {
        return Err(ApiErr::bad("Type the organization's name to confirm."));
    }
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    for t in tables {
        conn.execute(&format!("DELETE FROM \"{}\"", t.replace('"', "")), [])?;
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    db::meta_set(&conn, "deleted", &now().to_be_bytes())?;
    db::meta_set(&conn, "org_name", name.as_bytes())?;
    // A copy of the server file, kept by the server's own backups, goes too.
    if crate::local::replaying().is_none()
        && let Some(dir) = app.config().backups_dir(&app.dir)
    {
        let _ = std::fs::remove_dir_all(dir);
        // Its Stack written as files (Readable folders), and the copy a restore left.
        let _ = std::fs::remove_dir_all(app.dir.join(crate::STACK_DIR));
        let _ = std::fs::remove_file(app.dir.join(format!("{}.before-restore", crate::DB_FILE)));
    }
    let _ = conn.execute_batch("VACUUM;");
    Ok(Json(PushReply::default()))
}

/// An admin unlocks a member locked out by wrong PINs.
async fn reset_pin(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Rules)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let id = MemberId(req.id);
    let m = member(&conn, id)?.ok_or_else(|| ApiErr::not_found("member"))?;
    conn.execute(
        "UPDATE members SET pin_fails = 0 WHERE id = ?1",
        [id.to_string()],
    )?;
    // D-98: a shared folder's computers count their own wrong tries; this tells them.
    db::meta_set_json(&conn, &format!("pin_reset:{}", id), &now())?;
    let mut e = caller.event(Action::MemberChanged);
    e.note = format!("PIN unlocked for {}", m.name);
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

/// Signs a member out of every device (their remembered devices are forgotten too).
async fn sign_out_member(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let id = MemberId(req.id);
    let m = member(&conn, id)?.ok_or_else(|| ApiErr::not_found("member"))?;
    if is_admin_role(&m.role) && !caller.role.can(Perm::Admins) {
        return Err(ApiErr::forbidden("Only an Admin signs an admin out."));
    }
    end_sessions(&conn, id)?;
    let mut e = caller.event(Action::SignedOut);
    e.note = m.name.clone();
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

fn end_sessions(conn: &Connection, id: MemberId) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM sessions WHERE member = ?1", [id.to_string()])?;
    conn.execute("DELETE FROM remembered WHERE member = ?1", [id.to_string()])?;
    conn.execute("DELETE FROM codes WHERE member = ?1", [id.to_string()])?;
    Ok(())
}

// ---------- State ----------

/// The organization (or Super Admin) key as the caller's computer holds it (D-193): wrapped to
/// the member's first key in `first`, to another computer's in `other`.
fn held_key(
    conn: &Connection,
    first: &str,
    other: &str,
    caller: &Caller,
) -> rusqlite::Result<Option<Vec<u8>>> {
    match &caller.key {
        Some(k) => conn
            .query_row(
                &format!("SELECT wrapped FROM {other} WHERE public = ?1"),
                [&k[..]],
                |r| r.get(0),
            )
            .optional(),
        None => conn
            .query_row(
                &format!("SELECT wrapped FROM {first} WHERE member = ?1"),
                [caller.id.to_string()],
                |r| r.get(0),
            )
            .optional(),
    }
}

/// The keys of `who` (first and other computers) without their copy of the key kept in
/// `first` / `other`: the caller's app wraps them (never its own computer's).
fn missing_keys(
    conn: &Connection,
    first: &str,
    other: &str,
    who: &[&Member],
    caller: &Caller,
) -> rusqlite::Result<Vec<Pending>> {
    let mut out = vec![];
    for m in who {
        let mine = m.id == caller.id;
        if !(mine && caller.key.is_none())
            && !conn
                .prepare(&format!("SELECT 1 FROM {first} WHERE member = ?1"))?
                .exists([m.id.to_string()])?
        {
            out.push(Pending {
                space: SpaceId(Uuid::nil()),
                member: m.id,
                account_public: m.account_public,
                granted_by: None,
            });
        }
        for (k, _) in device_keys(conn, m.id)? {
            if (mine && caller.key == Some(k))
                || conn
                    .prepare(&format!("SELECT 1 FROM {other} WHERE public = ?1"))?
                    .exists([&k[..]])?
            {
                continue;
            }
            out.push(Pending {
                space: SpaceId(Uuid::nil()),
                member: m.id,
                account_public: k,
                granted_by: None,
            });
        }
    }
    Ok(out)
}

async fn state(State(app): State<Arc<App>>, caller: Caller) -> Res<seamline_proto::org::State> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let me = member(&conn, caller.id)?.ok_or_else(|| ApiErr::not_found("member"))?;
    let manage = caller.role.can(Perm::Manage);
    let audit = caller.role.can(Perm::Audit);
    let all = members(&conn)?;
    let views = all
        .iter()
        .map(|m| view(&conn, m))
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut invites = vec![];
    if manage {
        let mut st = conn.prepare(
            "SELECT id, name, email, role, spaces, created, expires FROM invites WHERE expires > ?1 AND role != '' ORDER BY created",
        )?;
        invites = st
            .query_map([now()], |r| {
                Ok(InviteView {
                    id: r.get::<_, String>(0)?.parse().unwrap_or_default(),
                    name: r.get(1)?,
                    email: r.get(2)?,
                    role: r.get(3)?,
                    spaces: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                    created: r.get(5)?,
                    expires: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        // The first administrator's code has no e-mail: it stays out of the list.
        invites.retain(|i: &InviteView| !i.email.is_empty());
        if !caller.role.can(Perm::Admins) {
            let mut kept = vec![];
            for i in invites {
                if sensitive_invite(&conn, &i.id.to_string())? == Some(false) {
                    kept.push(i);
                }
            }
            invites = kept;
        }
    }

    let sql = if manage {
        "SELECT id, sealed, mode, key_gen, org_wrapped, recovery_wrapped, needs_rekey, reserved FROM spaces ORDER BY created".to_owned()
    } else {
        "SELECT id, sealed, mode, key_gen, org_wrapped, recovery_wrapped, needs_rekey, reserved FROM spaces WHERE id IN (SELECT space FROM access WHERE member = ?1) ORDER BY created".to_owned()
    };
    let mut st = conn.prepare(&sql)?;
    let map = |r: &rusqlite::Row| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, u32>(3)?,
            r.get::<_, Option<Vec<u8>>>(4)?,
            r.get::<_, Option<Vec<u8>>>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, i64>(7)? != 0,
        ))
    };
    let rows: Vec<_> = if manage {
        st.query_map([], map)?.collect::<rusqlite::Result<_>>()?
    } else {
        st.query_map([caller.id.to_string()], map)?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut spaces = vec![];
    let mut pending = vec![];
    let see_reserved = caller.role.can(Perm::Admins);
    for (id, sealed, mode, key_gen, org_wrapped, recovery_wrapped, needs_rekey, reserved) in rows {
        let sid = SpaceId(id.parse().unwrap_or_default());
        // Reserved spaces (D-61): only Super Admins and their members see them.
        if reserved && !see_reserved && !in_space(&conn, sid, caller.id)? {
            continue;
        }
        let mut st = conn.prepare(
            "SELECT a.member, a.wrapped, m.account_public, a.granted_by FROM access a JOIN members m ON m.id = a.member WHERE a.space = ?1 AND m.revoked IS NULL",
        )?;
        #[allow(clippy::type_complexity)]
        let access: Vec<(String, Option<Vec<u8>>, Vec<u8>, Option<String>)> = st
            .query_map([&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mine = access.iter().find(|a| a.0 == caller.id.to_string());
        let wrapped = match (&caller.key, mine) {
            // D-193: another computer gets the copy wrapped to its own key.
            (Some(k), Some(_)) => conn
                .query_row(
                    "SELECT wrapped FROM key_access WHERE space = ?1 AND public = ?2",
                    params![&id, &k[..]],
                    |r| r.get(0),
                )
                .optional()?,
            (None, Some(a)) => a.1.clone(),
            (_, None) => None,
        };
        for (m, w, public, by) in &access {
            let member = MemberId(m.parse().unwrap_or_default());
            let granted_by = by.as_ref().and_then(|b| b.parse().ok()).map(MemberId);
            if w.is_none() {
                pending.push(Pending {
                    space: sid,
                    member,
                    account_public: public.clone().try_into().unwrap_or([0; 32]),
                    granted_by,
                });
            }
            for (k, _) in device_keys(&conn, member)? {
                if !conn
                    .prepare("SELECT 1 FROM key_access WHERE space = ?1 AND public = ?2")?
                    .exists(params![&id, &k[..]])?
                {
                    pending.push(Pending {
                        space: sid,
                        member,
                        account_public: k,
                        granted_by,
                    });
                }
            }
        }
        let escrow: Option<Vec<u8>> = conn
            .query_row(
                "SELECT super_wrapped FROM spaces WHERE id = ?1",
                [&id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let items: u32 = conn.query_row(
            "SELECT count(*) FROM records WHERE space = ?1 AND deleted IS NULL",
            [&id],
            |r| r.get(0),
        )?;
        spaces.push(SpaceView {
            id: sid,
            sealed,
            mode: if mode == "standard" {
                SpaceMode::Standard
            } else {
                SpaceMode::EndToEnd
            },
            key_gen,
            wrapped,
            org_wrapped: if manage { org_wrapped } else { None },
            recovery_wrapped: if manage { recovery_wrapped } else { None },
            members: access
                .iter()
                .map(|a| MemberId(a.0.parse().unwrap_or_default()))
                .collect(),
            items,
            needs_rekey: manage && needs_rekey != 0,
            reserved,
            owner: if reserved {
                owner_of(&conn, sid)?
            } else {
                None
            },
            escrowed: reserved && escrow.is_some(),
            // D-207: the copy for the Super Admin key, once the space has no owner.
            escrow: escrow.filter(|_| {
                reserved && see_reserved && owner_of(&conn, sid).ok().flatten().is_none()
            }),
        });
    }
    // Members' space lists name only the spaces this caller sees.
    let shown: BTreeSet<SpaceId> = spaces.iter().map(|s| s.id).collect();
    let views: Vec<MemberView> = views
        .into_iter()
        .map(|mut v| {
            v.spaces.retain(|s| shown.contains(s));
            v
        })
        .collect();

    let org_key: Option<Vec<u8>> = if is_admin_role(&me.role) {
        held_key(&conn, "admin_keys", "key_admin", &caller)?
    } else {
        None
    };
    let mut pending_admins = vec![];
    if org_key.is_some() {
        let admins: Vec<&Member> = all.iter().filter(|m| is_admin_role(&m.role)).collect();
        pending_admins = missing_keys(&conn, "admin_keys", "key_admin", &admins, &caller)?;
    }
    let super_key: Option<Vec<u8>> = if me.role == SUPER_ADMIN {
        held_key(&conn, "super_keys", "key_super", &caller)?
    } else {
        None
    };
    let mut pending_supers = vec![];
    if super_key.is_some() {
        let supers: Vec<&Member> = all.iter().filter(|m| m.role == SUPER_ADMIN).collect();
        pending_supers = missing_keys(&conn, "super_keys", "key_super", &supers, &caller)?;
    }
    // Groups an invitation named: only those who manage members add them (mockup 58a).
    let mut views = views;
    if !manage {
        for v in &mut views {
            v.join_groups.clear();
        }
    }
    let events: u64 = if audit {
        conn.query_row("SELECT count(*) FROM log", [], |r| r.get::<_, i64>(0))? as u64
    } else {
        0
    };
    Ok(Json(seamline_proto::org::State {
        org: org_info(&conn, &app.cert)?,
        me: view(&conn, &me)?,
        roles: db::roles(&conn),
        policy: db::policy(&conn),
        members: views,
        invites,
        spaces,
        pending,
        org_key,
        pending_admins,
        super_key,
        pending_supers,
        seq: db::seq(&conn)?,
        integrity: if audit {
            db::meta_json(&conn, "integrity")
        } else {
            None
        },
        events,
        methods: app.config().methods(),
        providers: providers(&app),
        pin_set: db::meta_get(&conn, "pin")?.is_some(),
        access_secret: if crate::local::replaying().is_some() {
            db::meta_json(&conn, "pin")
        } else {
            None
        },
        moved_in: if caller.role.is_super() {
            db::meta_json(&conn, "moved_in")
        } else {
            None
        },
        here_since: if caller.role.is_super() {
            db::meta_json(&conn, crate::HERE_SINCE)
        } else {
            None
        },
        only: only_spaces(&conn)?,
    }))
}

// ---------- Records ----------

const ROW_COLS: &str = "kind, id, space, sealed, rev, updated, deleted, changed, key_gen";
/// The same for a file's piece, without its bytes (all of it in the index `records_pieces`).
const PIECE_COLS: &str = "kind, id, space, x'', rev, updated, deleted, changed, key_gen";

fn row_from(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row {
        kind: r.get(0)?,
        id: r.get(1)?,
        space: SpaceId(r.get::<_, String>(2)?.parse().unwrap_or_default()),
        sealed: r.get(3)?,
        rev: r.get(4)?,
        updated: r.get(5)?,
        deleted: r.get(6)?,
        changed: r.get(7)?,
        key_gen: r.get(8)?,
    })
}

const PAGE: usize = 1000;

async fn pull(State(app): State<Arc<App>>, caller: Caller, Json(req): Json<Pull>) -> Res<Changes> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let me = caller.id.to_string();
    // 0.5.4: a file's pieces come by `/v1/pieces` when the file is opened. S-19: then their
    // lines are read from an index of their own: a line's numbers lie after its bytes, and
    // SQLite goes through all of these to reach them (the whole Stack read from the disk at
    // each start of each app).
    let lazy = req.lazy_blobs;
    let no_pieces = if lazy { "AND kind != 'blob'" } else { "" };
    let since = req.since as i64;
    let mut st = conn.prepare(&format!(
        "SELECT {ROW_COLS}, seq FROM records INDEXED BY records_seq WHERE seq > ?1 {no_pieces} AND space IN (SELECT space FROM access WHERE member = ?2) ORDER BY seq LIMIT {PAGE}"
    ))?;
    // S-19: read one by one and stopped at PULL_BYTES (one row at least), never the thousand
    // rows of a page first: files' pieces made a gigabyte of them on a NAS.
    let mut rows: Vec<(Row, u64)> = vec![];
    let mut read = 0usize;
    let mut cut = false;
    for r in st.query_map(params![since, me], |r| {
        Ok((row_from(r)?, r.get::<_, i64>(9)? as u64))
    })? {
        let r = r?;
        read += r.0.sealed.len();
        if !rows.is_empty() && read > seamline_proto::org::PULL_BYTES {
            cut = true;
            break;
        }
        rows.push(r);
    }
    drop(st);
    cut |= rows.len() == PAGE;
    if lazy {
        // Up to the same change number, then the first of both.
        let last = rows.last().filter(|_| cut).map_or(i64::MAX, |r| r.1 as i64);
        let mut st = conn.prepare(&format!(
            "SELECT {PIECE_COLS}, seq FROM records INDEXED BY records_pieces
             WHERE kind = 'blob' AND seq > ?1 AND seq < ?3 AND space IN (SELECT space FROM access WHERE member = ?2) ORDER BY seq LIMIT {PAGE}"
        ))?;
        for r in st.query_map(params![since, me, last], |r| {
            Ok((row_from(r)?, r.get::<_, i64>(9)? as u64))
        })? {
            rows.push(r?);
        }
        rows.sort_by_key(|r| r.1);
        if rows.len() >= PAGE {
            rows.truncate(PAGE);
            cut = true;
        }
    }
    let mut st = conn.prepare(&format!(
        "SELECT kind, id, seq FROM purged WHERE seq > ?1 AND space IN (SELECT space FROM access WHERE member = ?2) ORDER BY seq LIMIT {PAGE}"
    ))?;
    let mut purged: Vec<(String, String, u64)> = st
        .query_map(params![req.since as i64, me], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut upto = db::seq(&conn)?;
    if cut {
        upto = upto.min(rows.last().map_or(upto, |r| r.1));
    }
    if purged.len() == PAGE {
        upto = upto.min(purged.last().map_or(upto, |p| p.2));
    }
    rows.retain(|r| r.1 <= upto);
    purged.retain(|p| p.2 <= upto);
    let mut out: Vec<Row> = rows.into_iter().map(|r| r.0).collect();
    let mut bytes: usize = out.iter().map(|r| r.sealed.len()).sum();
    let there: BTreeSet<(String, String)> =
        out.iter().map(|r| (r.kind.clone(), r.id.clone())).collect();
    // Spaces asked whole, in `(kind, id)` order, resumed after `full_after` for the first; what
    // does not fit comes back as `full_rest` / `full_after` for the next answer.
    let mut full_rest = vec![];
    let mut full_after = None;
    let mut after = req.full_after;
    let mut spaces = req.full.into_iter();
    while let Some(s) = spaces.next() {
        if !in_space(&conn, s, caller.id)? {
            after = None;
            continue;
        }
        let (k0, i0) = after.take().unwrap_or_default();
        // Kind by kind, the pieces from their index (S-19).
        let kinds: Vec<String> = conn
            .prepare(
                "SELECT DISTINCT kind FROM records WHERE space = ?1 AND kind >= ?2 ORDER BY kind",
            )?
            .query_map(params![s.to_string(), k0], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut stopped = None;
        'space: for kind in kinds {
            let from = if kind == k0 { i0.as_str() } else { "" };
            let mut st = if lazy && kind == "blob" {
                conn.prepare(&format!(
                    "SELECT {PIECE_COLS} FROM records INDEXED BY records_pieces WHERE kind = 'blob' AND kind = ?2 AND space = ?1 AND id > ?3 ORDER BY id"
                ))?
            } else {
                conn.prepare(&format!(
                    "SELECT {ROW_COLS} FROM records WHERE space = ?1 AND kind = ?2 AND id > ?3 ORDER BY id"
                ))?
            };
            for r in st.query_map(params![s.to_string(), kind, from], row_from)? {
                let r = r?;
                if there.contains(&(r.kind.clone(), r.id.clone())) {
                    continue;
                }
                if bytes + r.sealed.len() > seamline_proto::org::PULL_BYTES && !out.is_empty() {
                    stopped = Some(());
                    break 'space;
                }
                bytes += r.sealed.len();
                full_after = Some((r.kind.clone(), r.id.clone()));
                out.push(r);
            }
        }
        if stopped.is_some() {
            full_rest.push(s);
            full_rest.extend(spaces);
            break;
        }
        full_after = None;
    }
    if full_rest.is_empty() {
        full_after = None;
    }
    Ok(Json(Changes {
        rows: out,
        purged: purged.into_iter().map(|p| (p.0, p.1)).collect(),
        seq: upto,
        full_rest,
        full_after,
        again: vec![],
    }))
}

/// 0.5.4: file pieces by id, from the spaces the caller reaches (at most `PULL_BYTES` an
/// answer; the app asks again for the rest).
async fn pieces(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::Pieces>,
) -> Res<Vec<Row>> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let me = caller.id.to_string();
    let mut st = conn.prepare(&format!(
        "SELECT {ROW_COLS} FROM records WHERE kind = 'blob' AND id = ?1 AND space IN (SELECT space FROM access WHERE member = ?2)"
    ))?;
    let mut out = vec![];
    let mut bytes = 0usize;
    for id in &req.ids {
        if let Some(r) = st.query_row(params![id, me], row_from).optional()? {
            if !out.is_empty() && bytes + r.sealed.len() > seamline_proto::org::PULL_BYTES {
                break;
            }
            bytes += r.sealed.len();
            out.push(r);
        }
    }
    Ok(Json(out))
}

fn existing(conn: &Connection, kind: &str, id: &str) -> rusqlite::Result<Option<Row>> {
    conn.query_row(
        &format!("SELECT {ROW_COLS} FROM records WHERE kind = ?1 AND id = ?2"),
        [kind, id],
        row_from,
    )
    .optional()
}

/// Versions kept per item.
const KEEP_VERSIONS: i64 = 20;

async fn push(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Changes>,
) -> Res<PushReply> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let tx = conn.unchecked_transaction()?;
    let mut refused = vec![];
    // 0.5.8 (Cleis mockup 97): why, for the logs.
    let mut why: Vec<String> = vec![];
    let t = now();
    for row in req.rows {
        let mut refuse = |refused: &mut Vec<(String, String)>, reason: String| {
            refused.push((row.kind.clone(), row.id.clone()));
            why.push(reason);
        };
        let server_gen = key_gen(&conn, row.space)?;
        let first = if !seamline_proto::is_record_kind(&row.kind) {
            Some("unknown kind".to_owned())
        } else if !has_key(&conn, row.space, caller.id)? {
            Some("no key to this space".to_owned())
        } else if server_gen != Some(row.key_gen) {
            Some(format!(
                "old key generation (sent {}, server {})",
                row.key_gen,
                server_gen.map_or("none".to_owned(), |g| g.to_string())
            ))
        } else {
            None
        };
        if let Some(r) = first {
            refuse(&mut refused, r);
            continue;
        }
        let ex = existing(&conn, &row.kind, &row.id)?;
        let perm = match &ex {
            Some(ex) if ex.deleted.is_some() != row.deleted.is_some() => Perm::Delete,
            None if row.deleted.is_some() => Perm::Delete,
            _ => Perm::Edit,
        };
        let erased = ex.is_none()
            && conn
                .prepare("SELECT 1 FROM purged WHERE kind = ?1 AND id = ?2")?
                .exists([&row.kind, &row.id])?;
        let allowed = caller.role.can(Perm::Edit)
            && caller.role.can(perm)
            // Mockup 58e (D-193): the members' groups are made and changed by admins only.
            && (row.kind != "group" || caller.role.can(Perm::Manage))
            && (caller.role.is_admin() || !no_edit(&conn, row.space, caller.id)?)
            && match &ex {
                Some(ex) => {
                    ex.changed < row.changed
                        && (ex.space == row.space || has_key(&conn, ex.space, caller.id)?)
                        && (ex.space == row.space
                            || caller.role.is_admin()
                            || !no_edit(&conn, ex.space, caller.id)?)
                }
                None => {
                    // S-18: written again by an app that knew it was erased (Ctrl+Z). An older
                    // copy, brought by a computer that did not know yet, stays refused; so does
                    // a mailbox's record, which holds a sign-in: once disconnected, it only
                    // comes back under a new id.
                    !erased
                        || (row.kind != "mbox"
                            && req.again.iter().any(|(k, i)| *k == row.kind && *i == row.id))
                }
            };
        if !allowed {
            let reason = if !caller.role.can(Perm::Edit) || !caller.role.can(perm) {
                "the role cannot change it".to_owned()
            } else if row.kind == "group" && !caller.role.can(Perm::Manage) {
                "groups are made by admins".to_owned()
            } else if !caller.role.is_admin() && no_edit(&conn, row.space, caller.id)? {
                "read only in this space".to_owned()
            } else if let Some(ex) = &ex {
                if ex.changed >= row.changed {
                    "older than the server's copy".to_owned()
                } else {
                    "in a space this member cannot change".to_owned()
                }
            } else {
                "erased on the server".to_owned()
            };
            refuse(&mut refused, reason);
            continue;
        }
        if erased {
            conn.execute(
                "DELETE FROM purged WHERE kind = ?1 AND id = ?2",
                [&row.kind, &row.id],
            )?;
        }
        if ex.is_some() {
            conn.execute(
                "INSERT INTO versions(kind, id, space, sealed, rev, updated, deleted, changed, key_gen, author, saved)
                 SELECT kind, id, space, sealed, rev, updated, deleted, changed, key_gen, author, ?3 FROM records WHERE kind = ?1 AND id = ?2",
                params![row.kind, row.id, t],
            )?;
            conn.execute(
                "DELETE FROM versions WHERE kind = ?1 AND id = ?2 AND rowid NOT IN
                 (SELECT rowid FROM versions WHERE kind = ?1 AND id = ?2 ORDER BY changed DESC LIMIT ?3)",
                params![row.kind, row.id, KEEP_VERSIONS],
            )?;
        }
        let seq = db::next_seq(&conn)?;
        conn.execute(
            "INSERT INTO records(kind, id, space, sealed, rev, updated, deleted, changed, key_gen, seq, author)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(kind, id) DO UPDATE SET space = excluded.space, sealed = excluded.sealed, rev = excluded.rev,
               updated = excluded.updated, deleted = excluded.deleted, changed = excluded.changed,
               key_gen = excluded.key_gen, seq = excluded.seq, author = excluded.author",
            params![row.kind, row.id, row.space.to_string(), row.sealed, row.rev, row.updated, row.deleted,
                    row.changed, row.key_gen, seq as i64, caller.id.to_string()],
        )?;
        let action = match (&ex, row.deleted) {
            (None, _) => Action::Created,
            (Some(ex), Some(_)) if ex.deleted.is_none() => Action::Deleted,
            (Some(ex), None) if ex.deleted.is_some() => Action::Restored,
            _ => Action::Edited,
        };
        let mut e = caller.event(action);
        e.space = Some(row.space);
        e.item = Some(format!("{}/{}", row.kind, row.id));
        app.record(&conn, e)?;
    }
    for (kind, id) in req.purged {
        let Some(ex) = existing(&conn, &kind, &id)? else {
            continue;
        };
        if !caller.role.can(Perm::Delete)
            // S-19: the members' groups are made, changed and erased by admins only (the
            // replays of a shared folder keep the rule every copy knew).
            || (kind == "group"
                && !caller.role.can(Perm::Manage)
                && crate::local::replaying().is_none())
            || !has_key(&conn, ex.space, caller.id)?
            || (!caller.role.is_admin() && no_edit(&conn, ex.space, caller.id)?)
        {
            refused.push((kind, id));
            why.push("the role cannot erase it here".to_owned());
            continue;
        }
        let seq = db::next_seq(&conn)?;
        conn.execute(
            "DELETE FROM records WHERE kind = ?1 AND id = ?2",
            [&kind, &id],
        )?;
        conn.execute(
            "DELETE FROM versions WHERE kind = ?1 AND id = ?2",
            [&kind, &id],
        )?;
        conn.execute(
            "INSERT INTO purged(kind, id, space, at, seq) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(kind, id) DO UPDATE SET at = excluded.at, seq = excluded.seq",
            params![kind, id, ex.space.to_string(), t, seq as i64],
        )?;
        let mut e = caller.event(Action::Erased);
        e.space = Some(ex.space);
        e.item = Some(format!("{kind}/{id}"));
        app.record(&conn, e)?;
    }
    if !refused.is_empty() {
        let name = member(&conn, caller.id)?
            .map(|m| m.name)
            .unwrap_or_default();
        let detail: Vec<String> = refused
            .iter()
            .zip(&why)
            .map(|((k, i), w)| format!("{k}/{i}: {w}"))
            .collect();
        crate::serverlog::note(
            &conn,
            "error",
            "Push",
            &format!("{} row(s) refused", refused.len()),
            &detail.join("\n"),
            &name,
        );
    }
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused,
        refused_why: why,
    }))
}

async fn versions(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Versions>,
) -> Res<VersionList> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let Some(ex) = existing(&conn, &req.kind, &req.id)? else {
        return Err(ApiErr::not_found("No such item."));
    };
    if !has_key(&conn, ex.space, caller.id)? {
        return Err(ApiErr::forbidden("Not shared with you."));
    }
    let mut st = conn.prepare(&format!(
        "SELECT {ROW_COLS} FROM versions WHERE kind = ?1 AND id = ?2 ORDER BY changed DESC"
    ))?;
    let rows = st
        .query_map([&req.kind, &req.id], row_from)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(VersionList { rows }))
}

// ---------- Spaces and keys ----------

async fn create_space(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<NewSpace>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if space_exists(&conn, req.id)? {
        return Err(ApiErr::bad("This space already exists."));
    }
    if req.mode == SpaceMode::Standard && req.org_wrapped.is_none() {
        return Err(ApiErr::bad("A Standard space needs its recovery copy."));
    }
    if req.reserved {
        caller.can(Perm::Admins)?;
        if req.mode != SpaceMode::EndToEnd || req.org_wrapped.is_some() {
            return Err(ApiErr::bad("A reserved space is end-to-end."));
        }
    }
    let mut only = only_spaces(&conn)?;
    if let Some(u) = &req.only {
        if !is_space_use(u) {
            return Err(ApiErr::bad("Unknown use of a space."));
        }
        if only.contains_key(u) {
            return Err(ApiErr::only_one());
        }
    }
    let tx = conn.unchecked_transaction()?;
    if let Some(u) = req.only.clone() {
        only.insert(u, req.id);
        db::meta_set_json(&conn, ONLY, &only)?;
    }
    conn.execute(
        "INSERT INTO spaces(id, sealed, mode, key_gen, org_wrapped, recovery_wrapped, created, reserved, owner) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8)",
        params![req.id.to_string(), req.sealed, mode_str(req.mode), req.org_wrapped, req.recovery_wrapped, now(), req.reserved, req.reserved.then(|| caller.id.to_string())],
    )?;
    // D-193: made on another computer of the member, the key is wrapped to that computer; the
    // member's first key gets its copy as a pending grant.
    let first: Option<&[u8]> = caller.key.is_none().then_some(&req.wrapped[..]);
    conn.execute(
        "INSERT INTO access(space, member, wrapped, granted_by) VALUES (?1, ?2, ?3, ?2)",
        params![req.id.to_string(), caller.id.to_string(), first],
    )?;
    if let Some(k) = &caller.key {
        conn.execute(
            "INSERT INTO key_access(space, public, wrapped) VALUES (?1, ?2, ?3)",
            params![req.id.to_string(), &k[..], req.wrapped],
        )?;
    }
    let mut e = caller.event(Action::SpaceCreated);
    e.space = Some(req.id);
    app.record(&conn, e)?;
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

/// The spaces of which the organization has one (S-18), by use.
const ONLY: &str = "only_spaces";

/// Those still there (a restored or older file may name one that is not).
fn only_spaces(conn: &Connection) -> rusqlite::Result<BTreeMap<String, SpaceId>> {
    let mut m: BTreeMap<String, SpaceId> = db::meta_json(conn, ONLY).unwrap_or_default();
    let mut gone = vec![];
    for (u, id) in &m {
        if !space_exists(conn, *id)? {
            gone.push(u.clone());
        }
    }
    for u in gone {
        m.remove(&u);
    }
    Ok(m)
}

/// S-18: names the space of a use the organization has one of, for one made before 0.5.10; the
/// first one named keeps it.
async fn only_space(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<OnlySpace>,
) -> Res<OnlySpace> {
    caller.can(Perm::Manage)?;
    if !is_space_use(&req.only) {
        return Err(ApiErr::bad("Unknown use of a space."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut only = only_spaces(&conn)?;
    if let Some(id) = only.get(&req.only) {
        return Ok(Json(OnlySpace { space: *id, ..req }));
    }
    if !space_exists(&conn, req.space)? {
        return Err(ApiErr::not_found("No such space."));
    }
    if !has_key(&conn, req.space, caller.id)? {
        return Err(ApiErr::forbidden("You do not hold this space's key."));
    }
    only.insert(req.only.clone(), req.space);
    db::meta_set_json(&conn, ONLY, &only)?;
    Ok(Json(req))
}

async fn rekey(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Rekey>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let Some(cur) = key_gen(&conn, req.space)? else {
        return Err(ApiErr::not_found("No such space."));
    };
    if !has_key(&conn, req.space, caller.id)? {
        return Err(ApiErr::forbidden("You do not hold this space's key."));
    }
    guard_reserved(&conn, &caller, req.space)?;
    if is_reserved(&conn, req.space)?
        && (req.mode != SpaceMode::EndToEnd || req.org_wrapped.is_some())
    {
        return Err(ApiErr::bad("A reserved space stays end-to-end."));
    }
    if req.key_gen != cur + 1 {
        return Err(ApiErr::bad("The space changed meanwhile; try again."));
    }
    if req.mode == SpaceMode::Standard && req.org_wrapped.is_none() {
        return Err(ApiErr::bad("A Standard space needs its recovery copy."));
    }
    let space = req.space.to_string();
    let changed_meanwhile = || ApiErr::bad("The space changed meanwhile; try again.");
    let mut st = conn.prepare("SELECT kind, id, changed FROM records WHERE space = ?1")?;
    let present: BTreeMap<(String, String), i64> = st
        .query_map([&space], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut sent: BTreeMap<(String, String), i64> = req
        .rows
        .iter()
        .filter(|r| r.space == req.space)
        .map(|r| ((r.kind.clone(), r.id.clone()), r.changed))
        .collect();
    if sent.len() != req.rows.len() {
        return Err(changed_meanwhile());
    }
    // S-19: the rows sent before, in parts, by this member for this key.
    let mut staged = vec![];
    if req.staged {
        let mut st = conn.prepare(
            "SELECT kind, id, changed FROM rekey_rows WHERE space = ?1 AND key_gen = ?2 AND member = ?3",
        )?;
        staged = st
            .query_map(params![&space, req.key_gen, caller.id.to_string()], |r| {
                Ok(((r.get(0)?, r.get(1)?), r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<((String, String), i64)>>>()?;
        for (k, changed) in &staged {
            if sent.insert(k.clone(), *changed).is_some() {
                return Err(changed_meanwhile());
            }
        }
    }
    if present.len() != sent.len() || !present.keys().eq(sent.keys()) {
        return Err(changed_meanwhile());
    }
    // S-19: a row another member changed since the caller read it would be put back as it was
    // (the replays of a shared folder keep the rule every copy knew).
    if crate::local::replaying().is_none()
        && present
            .iter()
            .any(|(k, at)| sent.get(k).is_none_or(|c| c < at))
    {
        return Err(changed_meanwhile());
    }
    let tx = conn.unchecked_transaction()?;
    for r in &req.rows {
        let seq = db::next_seq(&conn)?;
        conn.execute(
            "UPDATE records SET sealed = ?3, key_gen = ?4, seq = ?5, changed = ?6, rev = ?7 WHERE kind = ?1 AND id = ?2",
            params![r.kind, r.id, r.sealed, req.key_gen, seq as i64, r.changed, r.rev],
        )?;
    }
    for ((kind, id), _) in &staged {
        let seq = db::next_seq(&conn)?;
        conn.execute(
            "UPDATE records SET (sealed, changed, rev) =
               (SELECT x.sealed, x.changed, x.rev FROM rekey_rows x WHERE x.space = ?1 AND x.kind = ?2 AND x.id = ?3),
               key_gen = ?4, seq = ?5 WHERE kind = ?2 AND id = ?3",
            params![&space, kind, id, req.key_gen, seq as i64],
        )?;
    }
    conn.execute("DELETE FROM rekey_rows WHERE space = ?1", [&space])?;
    // Earlier versions are sealed with the old key, which members no longer keep.
    conn.execute(
        "DELETE FROM versions WHERE space = ?1",
        [req.space.to_string()],
    )?;
    conn.execute(
        "UPDATE spaces SET sealed = ?2, mode = ?3, key_gen = ?4, org_wrapped = ?5, recovery_wrapped = ?6, needs_rekey = 0, super_wrapped = NULL WHERE id = ?1",
        params![req.space.to_string(), req.sealed, mode_str(req.mode), req.key_gen, req.org_wrapped, req.recovery_wrapped],
    )?;
    conn.execute(
        "UPDATE access SET wrapped = NULL WHERE space = ?1",
        [req.space.to_string()],
    )?;
    // D-193: the members' other computers get the new key wrapped again (pending).
    conn.execute(
        "DELETE FROM key_access WHERE space = ?1",
        [req.space.to_string()],
    )?;
    for w in req.wraps.iter().filter(|w| w.space == req.space) {
        conn.execute(
            "UPDATE access SET wrapped = ?3 WHERE space = ?1 AND member = ?2",
            params![req.space.to_string(), w.member.to_string(), w.wrapped],
        )?;
    }
    let mut e = caller.event(Action::SpaceReencrypted);
    e.space = Some(req.space);
    e.note = match req.mode {
        SpaceMode::Standard => "Standard".into(),
        SpaceMode::EndToEnd => "End-to-end".into(),
    };
    app.record(&conn, e)?;
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

/// S-19: part of a space's rows sealed with its next key, kept aside until `/v1/spaces/rekey`
/// (`staged`) puts them all in place: a space that holds files is larger than a request.
async fn rekey_rows(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<RekeyRows>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    if crate::local::replaying().is_some() {
        return Err(ApiErr::bad("A shared folder takes a space in one go."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let Some(cur) = key_gen(&conn, req.space)? else {
        return Err(ApiErr::not_found("No such space."));
    };
    if !has_key(&conn, req.space, caller.id)? {
        return Err(ApiErr::forbidden("You do not hold this space's key."));
    }
    guard_reserved(&conn, &caller, req.space)?;
    if req.key_gen != cur + 1 || req.rows.iter().any(|r| r.space != req.space) {
        return Err(ApiErr::bad("The space changed meanwhile; try again."));
    }
    let (space, me) = (req.space.to_string(), caller.id.to_string());
    let tx = conn.unchecked_transaction()?;
    if req.first {
        conn.execute("DELETE FROM rekey_rows WHERE space = ?1", [&space])?;
    }
    for r in &req.rows {
        conn.execute(
            "INSERT OR REPLACE INTO rekey_rows(space, kind, id, member, key_gen, sealed, rev, changed, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![&space, r.kind, r.id, &me, req.key_gen, r.sealed, r.rev, r.changed, now()],
        )?;
    }
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        ..Default::default()
    }))
}

async fn grants(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Grants>,
) -> Res<PushReply> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let admin = caller.role.can(Perm::Manage);
    let mut refused = vec![];
    for w in req.wraps {
        let org_copy = conn
            .prepare("SELECT 1 FROM spaces WHERE id = ?1 AND org_wrapped IS NOT NULL")?
            .exists([w.space.to_string()])?;
        // D-207: a Super Admin opens an ownerless reserved space through its copy for the
        // Super Admin key.
        let escrowed = caller.role.can(Perm::Admins)
            && is_reserved(&conn, w.space)?
            && owner_of(&conn, w.space)?.is_none()
            && conn
                .prepare("SELECT 1 FROM spaces WHERE id = ?1 AND super_wrapped IS NOT NULL")?
                .exists([w.space.to_string()])?;
        let can = has_key(&conn, w.space, caller.id)? || admin && org_copy || escrowed;
        let n = if !can {
            0
        } else if let Some(k) = wrap_other(&conn, &w)? {
            // D-193: another computer of a member who has the space.
            if other_key(&conn, w.member, k)? && in_space(&conn, w.space, w.member)? {
                conn.execute(
                    "INSERT OR IGNORE INTO key_access(space, public, wrapped) VALUES (?1, ?2, ?3)",
                    params![w.space.to_string(), k, w.wrapped],
                )?
            } else {
                0
            }
        } else {
            conn.execute(
                "UPDATE access SET wrapped = ?3 WHERE space = ?1 AND member = ?2 AND wrapped IS NULL",
                params![w.space.to_string(), w.member.to_string(), w.wrapped],
            )?
        };
        if n == 0 {
            refused.push((w.space.to_string(), w.member.to_string()));
        }
    }
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused,
        ..Default::default()
    }))
}

async fn admin_keys(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<AdminKeys>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    if !caller.role.is_admin() {
        return Err(ApiErr::forbidden("Administrators only."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let tx = conn.unchecked_transaction()?;
    let holds = conn
        .prepare("SELECT 1 FROM admin_keys WHERE member = ?1")?
        .exists([caller.id.to_string()])?;
    match (&req.org_public, db::meta_get(&conn, "org_public")?) {
        (Some(p), None) if p.len() == 32 => db::meta_set(&conn, "org_public", p)?,
        (Some(_), _) => return Err(ApiErr::bad("The organization key is already set.")),
        (None, None) => return Err(ApiErr::bad("No organization key yet.")),
        (None, Some(_)) if !holds => {
            return Err(ApiErr::forbidden("You do not hold the organization key."));
        }
        _ => {}
    }
    let mut refused = vec![];
    for w in req.wraps {
        let admin =
            member(&conn, w.member)?.is_some_and(|m| is_admin_role(&m.role) && m.revoked.is_none());
        let ok = admin
            && match wrap_other(&conn, &w)? {
                Some(k) => keep_other(&conn, "key_admin", w.member, k, &w.wrapped)?,
                None => {
                    conn.execute(
                        "INSERT OR IGNORE INTO admin_keys(member, wrapped) VALUES (?1, ?2)",
                        params![w.member.to_string(), w.wrapped],
                    )? == 1
                }
            };
        if !ok {
            refused.push((String::new(), w.member.to_string()));
        }
    }
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused,
        ..Default::default()
    }))
}

async fn recovery(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Recovery>,
) -> Res<OrgInfo> {
    caller.can(Perm::Keys)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let tx = conn.unchecked_transaction()?;
    if req.public.is_empty() {
        db::meta_del(&conn, "recovery_public")?;
        db::meta_del(&conn, "recovery_saved")?;
        conn.execute("UPDATE spaces SET recovery_wrapped = NULL", [])?;
    } else {
        if req.public.len() != 32 {
            return Err(ApiErr::bad("Bad key."));
        }
        db::meta_set(&conn, "recovery_public", &req.public)?;
        db::meta_set_json(&conn, "recovery_saved", &now())?;
        conn.execute("UPDATE spaces SET recovery_wrapped = NULL", [])?;
        for w in req.wraps {
            conn.execute(
                "UPDATE spaces SET recovery_wrapped = ?2 WHERE id = ?1",
                params![w.space.to_string(), w.wrapped],
            )?;
        }
    }
    let mut e = caller.event(Action::KeyRotated);
    e.note = if req.public.is_empty() {
        "Recovery key off".into()
    } else {
        "Recovery key".into()
    };
    app.record(&conn, e)?;
    tx.commit()?;
    Ok(Json(org_info(&conn, &app.cert)?))
}

async fn rotate(State(app): State<Arc<App>>, caller: Caller) -> Res<OrgInfo> {
    caller.can(Perm::Keys)?;
    let id = crate::tls::Identity::generate(&[]).map_err(|e| ApiErr::bad(&e))?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    db::meta_set(&conn, "next_cert", &id.cert)?;
    db::meta_set(&conn, "next_cert_key", &id.key)?;
    db::meta_set_json(&conn, "next_cert_at", &now())?;
    let mut e = caller.event(Action::KeyRotated);
    e.note = "Server key".into();
    app.record(&conn, e)?;
    Ok(Json(org_info(&conn, &app.cert)?))
}

// ---------- Sending: SMS, identity providers (mockup 57, D-187; e-mail retired, D-195) ----------

/// What the server sends with, without its secrets.
fn sending_view(c: &crate::config::Config) -> Sending {
    Sending {
        sms: c.sms.as_ref().map(|m| SmsSetting {
            url: m.url.clone(),
            method: m.method.clone(),
            headers: m
                .headers
                .iter()
                .map(|h| match h.split_once(':') {
                    Some((k, _)) => format!("{}: {HIDDEN}", k.trim()),
                    None => h.clone(),
                })
                .collect(),
            body: m.body.clone(),
        }),
        oidc: c
            .oidc
            .iter()
            .map(|p| OidcSetting {
                name: p.name.clone(),
                issuer: p.issuer.clone(),
                client_id: p.client_id.clone(),
                client_secret: (!p.client_secret.is_empty()).then(String::new),
                domains: p.domains.clone(),
            })
            .collect(),
    }
}

async fn sending(State(app): State<Arc<App>>, caller: Caller) -> Res<Sending> {
    caller.can(Perm::Rules)?;
    Ok(Json(sending_view(&app.config())))
}

async fn set_sending(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<SetSending>,
) -> Res<Sending> {
    caller.can(Perm::Rules)?;
    if crate::local::replaying().is_some() {
        return Err(ApiErr::bad("A shared folder sends nothing."));
    }
    let section = req.section.as_str();
    match section {
        "sms" => {
            if let Some(m) = &req.sms
                && !m.url.starts_with("https://")
            {
                return Err(ApiErr::bad("The SMS gateway must be reached by HTTPS."));
            }
        }
        "google" | "microsoft" => {
            if let Some(p) = &req.oidc
                && (!p.issuer.starts_with("https://") || p.client_id.trim().is_empty())
            {
                return Err(ApiErr::bad(
                    "Enter the issuer (https://…) and the client id.",
                ));
            }
        }
        _ => return Err(ApiErr::bad("Unknown section.")),
    }
    app.set_sending(|c| match section {
        "sms" => {
            let old = c.sms.take();
            c.sms = req.sms.map(|m| {
                let kept = |name: &str| {
                    old.as_ref().and_then(|o| {
                        o.headers.iter().find(|h| {
                            h.split_once(':')
                                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
                        })
                    })
                };
                crate::config::Sms {
                    url: m.url.trim().to_owned(),
                    method: if m.method.trim().is_empty() {
                        "POST".into()
                    } else {
                        m.method.trim().to_ascii_uppercase()
                    },
                    headers: m
                        .headers
                        .iter()
                        .filter(|h| !h.trim().is_empty())
                        .filter_map(|h| match h.split_once(':') {
                            Some((k, v)) if v.trim() == HIDDEN => kept(k.trim()).cloned(),
                            _ => Some(h.trim().to_owned()),
                        })
                        .collect(),
                    body: m.body,
                }
            });
        }
        name => {
            let old = c
                .oidc
                .iter()
                .position(|p| p.name == name)
                .map(|i| c.oidc.remove(i));
            if let Some(p) = req.oidc {
                c.oidc.push(crate::config::Oidc {
                    name: name.to_owned(),
                    issuer: p.issuer.trim().to_owned(),
                    client_id: p.client_id.trim().to_owned(),
                    client_secret: p
                        .client_secret
                        .filter(|s| !s.is_empty())
                        .or_else(|| old.as_ref().map(|o| o.client_secret.clone()))
                        .unwrap_or_default(),
                    domains: p
                        .domains
                        .iter()
                        .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
                        .filter(|d| !d.is_empty())
                        .collect(),
                    max_token_age: old.map_or(600, |o| o.max_token_age),
                });
            }
        }
    })
    .map_err(|e| ApiErr::bad(&e))?;
    {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = caller.event(Action::PolicyChanged);
        e.note = format!("Sending · {section}");
        app.record(&conn, e)?;
    }
    Ok(Json(sending_view(&app.config())))
}

/// Sends a test SMS to the phone typed, with what is saved.
async fn test_sending(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<TestSending>,
) -> Res<bool> {
    caller.can(Perm::Rules)?;
    let to = match req.method {
        Method::Sms => {
            let phone: String = req
                .to
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == '+')
                .collect();
            if phone.chars().filter(char::is_ascii_digit).count() < 8 {
                return Err(ApiErr::bad("Enter the phone number with its country code."));
            }
            phone
        }
        _ => return Err(ApiErr::bad("Nothing to test.")),
    };
    let a = app.clone();
    tokio::task::spawn_blocking(move || a.send_test(&to))
        .await
        .map_err(|_| ApiErr::bad("test"))?
        .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, "delivery", e, None))?;
    Ok(Json(true))
}

// ---------- Members, invitations, roles, policy ----------

/// Removes access rows; spaces whose key the member held are marked for re-encryption.
/// Drops the copies kept for `member`'s other computers in `table` (D-193).
fn drop_other(conn: &Connection, table: &str, member: MemberId) -> rusqlite::Result<()> {
    conn.execute(
        &format!(
            "DELETE FROM {table} WHERE public IN (SELECT public FROM member_keys WHERE member = ?1)"
        ),
        [member.to_string()],
    )?;
    Ok(())
}

fn drop_access(conn: &Connection, member: MemberId, spaces: &[SpaceId]) -> rusqlite::Result<()> {
    for s in spaces {
        let held = has_key(conn, *s, member)?;
        conn.execute(
            "DELETE FROM access WHERE space = ?1 AND member = ?2",
            [s.to_string(), member.to_string()],
        )?;
        conn.execute(
            "DELETE FROM key_access WHERE space = ?1 AND public IN (SELECT public FROM member_keys WHERE member = ?2)",
            [s.to_string(), member.to_string()],
        )?;
        if held {
            conn.execute(
                "UPDATE spaces SET needs_rekey = 1 WHERE id = ?1",
                [s.to_string()],
            )?;
        }
        // D-207: an owner who leaves the space leaves it to every Super Admin.
        conn.execute(
            "UPDATE spaces SET owner = NULL WHERE id = ?1 AND owner = ?2",
            [s.to_string(), member.to_string()],
        )?;
    }
    Ok(())
}

async fn update_member(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<MemberChange>,
) -> Res<MemberView> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let Some(m) = member(&conn, req.member)?.filter(|m| m.revoked.is_none()) else {
        return Err(ApiErr::not_found("No such member."));
    };
    let tx = conn.unchecked_transaction()?;
    let mut notes = vec![];
    if let Some(role) = &req.role
        && *role != m.role
    {
        let roles = db::roles(&conn);
        let Some(r) = roles.iter().find(|r| r.id == *role) else {
            return Err(ApiErr::bad("No such role."));
        };
        if (is_admin_role(&m.role) || is_admin_role(role)) && !caller.role.can(Perm::Admins) {
            return Err(ApiErr::forbidden("Only an Admin changes who is admin."));
        }
        if m.role == SUPER_ADMIN && supers(&conn)? <= 1 {
            return Err(ApiErr::bad("The organization needs an Admin."));
        }
        if is_admin_role(&m.role) && !is_admin_role(role) {
            conn.execute(
                "DELETE FROM admin_keys WHERE member = ?1",
                [m.id.to_string()],
            )?;
            drop_other(&conn, "key_admin", m.id)?;
        }
        if m.role == SUPER_ADMIN && role != SUPER_ADMIN {
            conn.execute(
                "DELETE FROM super_keys WHERE member = ?1",
                [m.id.to_string()],
            )?;
            drop_other(&conn, "key_super", m.id)?;
            // D-207: their reserved spaces go to every Super Admin.
            conn.execute(
                "UPDATE spaces SET owner = NULL WHERE owner = ?1",
                [m.id.to_string()],
            )?;
        }
        conn.execute(
            "UPDATE members SET role = ?2 WHERE id = ?1",
            params![m.id.to_string(), role],
        )?;
        notes.push(format!("role {}", r.name));
    }
    if let Some(spaces) = &req.spaces {
        // D-207: an Admin does not change a Super Admin's spaces (the hierarchy holds).
        if m.role == SUPER_ADMIN && m.id != caller.id && !caller.role.can(Perm::Admins) {
            return Err(ApiErr::forbidden("Only an Admin changes an Admin."));
        }
        let now_in: BTreeSet<SpaceId> = spaces_of(&conn, m.id)?.into_iter().collect();
        let mut want: BTreeSet<SpaceId> = spaces.iter().copied().collect();
        // Reserved spaces this caller cannot see stay as they are (D-61).
        if !caller.role.can(Perm::Admins) {
            for s in &now_in {
                if is_reserved(&conn, *s)? && !in_space(&conn, *s, caller.id)? {
                    want.insert(*s);
                }
            }
        }

        for s in now_in.symmetric_difference(&want) {
            guard_reserved(&conn, &caller, *s)?;
        }
        let gone: Vec<SpaceId> = now_in.difference(&want).copied().collect();
        drop_access(&conn, m.id, &gone)?;
        for s in want.difference(&now_in) {
            if space_exists(&conn, *s)? {
                conn.execute(
                    "INSERT OR IGNORE INTO access(space, member, granted_by) VALUES (?1, ?2, ?3)",
                    [s.to_string(), m.id.to_string(), caller.id.to_string()],
                )?;
            }
        }
        if now_in != want {
            notes.push("spaces".into());
        }
    }
    // 09/12/2026: the member's name corrected by an administrator (same hierarchy as the photo).
    if let Some(name) = req.name.as_deref().map(str::trim)
        && name != m.name
    {
        if name.is_empty() {
            return Err(ApiErr::bad("Enter a name."));
        }
        if is_admin_role(&m.role) && m.id != caller.id && !caller.role.can(Perm::Admins) {
            return Err(ApiErr::forbidden("Only an Admin renames an administrator."));
        }
        conn.execute(
            "UPDATE members SET name = ?2 WHERE id = ?1",
            params![m.id.to_string(), name],
        )?;
        notes.push(format!("renamed {name}"));
    }
    // 07/12/2026: the member's photo, set by an administrator (an Admin does not change
    // another administrator's: the hierarchy holds, as for roles).
    if let Some(photo) = &req.photo {
        if is_admin_role(&m.role) && m.id != caller.id && !caller.role.can(Perm::Admins) {
            return Err(ApiErr::forbidden(
                "Only an Admin changes an administrator's photo.",
            ));
        }
        let key = format!("photo:{}", m.id);
        if photo.is_empty() {
            db::meta_del(&tx, &key)?;
        } else if !photo.starts_with("data:image/") || photo.len() > PHOTO_MAX {
            return Err(ApiErr::bad("The photo is too large."));
        } else {
            db::meta_set_json(&tx, &key, photo)?;
        }
        notes.push("photo".into());
    }
    // D-101 (mockup 46f): rights in a space, below the role; administrators have them all.
    if let Some(limits) = &req.limits
        && !is_admin_role(&m.role)
    {
        let mut changed = false;
        for (space, l) in limits {
            guard_reserved(&conn, &caller, *space)?;
            let n = conn.execute(
                "UPDATE access SET no_edit = ?3, no_show = ?4
                 WHERE space = ?1 AND member = ?2 AND (no_edit != ?3 OR no_show != ?4)",
                params![
                    space.to_string(),
                    m.id.to_string(),
                    l.no_edit as i64,
                    l.no_show as i64
                ],
            )?;
            changed |= n > 0;
        }
        if changed {
            notes.push("rights in spaces".into());
        }
    }
    if let Some(export) = req.export
        && export != m.export
    {
        conn.execute(
            "UPDATE members SET export = ?2 WHERE id = ?1",
            params![m.id.to_string(), export as i64],
        )?;
        notes.push(if export { "export on" } else { "export off" }.into());
    }
    if !notes.is_empty() {
        let mut e = caller.event(Action::MemberChanged);
        e.note = format!("{}: {}", m.name, notes.join(", "));
        app.record(&conn, e)?;
    }
    tx.commit()?;
    let m = member(&conn, req.member)?.ok_or_else(|| ApiErr::not_found("member"))?;
    Ok(Json(view(&conn, &m)?))
}

/// S-20: the codes a removed member made (invitations, another computer of someone), and
/// those made for another computer of theirs, are good for nothing any more. How many
/// invitations. Not in a shared folder: its copies replay the same operations, whatever
/// version reads them.
fn drop_invites(conn: &Connection, member: &str) -> rusqlite::Result<usize> {
    if crate::local::replaying().is_some() {
        return Ok(0);
    }
    let n = conn.execute(
        "DELETE FROM invites WHERE created_by = ?1 AND role != ''",
        [member],
    )?;
    conn.execute(
        "DELETE FROM invites WHERE created_by = ?1 OR member = ?1",
        [member],
    )?;
    Ok(n)
}

async fn revoke(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let id = MemberId(req.id);
    if id == caller.id {
        return Err(ApiErr::bad("You cannot remove yourself."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let Some(m) = member(&conn, id)?.filter(|m| m.revoked.is_none()) else {
        return Err(ApiErr::not_found("No such member."));
    };
    if is_admin_role(&m.role) && !caller.role.can(Perm::Admins) {
        return Err(ApiErr::forbidden("Only an Admin removes an admin."));
    }
    if m.role == SUPER_ADMIN && supers(&conn)? <= 1 {
        return Err(ApiErr::bad("The organization needs an Admin."));
    }
    let tx = conn.unchecked_transaction()?;
    conn.execute(
        "UPDATE members SET revoked = ?2 WHERE id = ?1",
        params![id.to_string(), now()],
    )?;
    free_revoked_key(&conn, &m.account_public[..])?;
    for t in ["sessions", "remembered", "admin_keys", "super_keys"] {
        conn.execute(
            &format!("DELETE FROM {t} WHERE member = ?1"),
            [id.to_string()],
        )?;
    }
    let spaces = spaces_of(&conn, id)?;
    drop_access(&conn, id, &spaces)?;
    // D-193: the member's other computers go too (their copies with them).
    for t in ["key_admin", "key_super"] {
        drop_other(&conn, t, id)?;
    }
    conn.execute(
        "DELETE FROM member_keys WHERE member = ?1",
        [id.to_string()],
    )?;
    conn.execute(
        "DELETE FROM join_groups WHERE member = ?1",
        [id.to_string()],
    )?;
    let cancelled = drop_invites(&conn, &id.to_string())?;
    let by = member(&conn, caller.id)?
        .map(|x| x.name)
        .unwrap_or_default();
    crate::serverlog::note(
        &conn,
        "info",
        "Members",
        &match cancelled {
            0 => format!("{} removed", m.name),
            1 => format!("{} removed, 1 invitation of theirs cancelled", m.name),
            n => format!("{} removed, {n} invitations of theirs cancelled", m.name),
        },
        &m.email,
        &by,
    );
    let mut e = caller.event(Action::Revoked);
    e.note = m.name.clone();
    app.record(&conn, e)?;
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

/// Hands the Super Admin role to another member; the caller becomes Admin (D-60).
async fn transfer(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<MemberView> {
    caller.can(Perm::Admins)?;
    if !caller.role.is_super() {
        return Err(ApiErr::forbidden("Only an Admin transfers the role."));
    }
    let to = MemberId(req.id);
    if to == caller.id {
        return Err(ApiErr::bad("Choose another member."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let Some(m) = member(&conn, to)?.filter(|m| m.revoked.is_none()) else {
        return Err(ApiErr::not_found("No such member."));
    };
    let tx = conn.unchecked_transaction()?;
    conn.execute(
        "UPDATE members SET role = ?2 WHERE id = ?1",
        params![to.to_string(), SUPER_ADMIN],
    )?;
    conn.execute(
        "UPDATE members SET role = ?2 WHERE id = ?1",
        params![caller.id.to_string(), ADMIN],
    )?;
    conn.execute(
        "DELETE FROM super_keys WHERE member = ?1",
        [caller.id.to_string()],
    )?;
    drop_other(&conn, "key_super", caller.id)?;
    // D-207: their reserved spaces go to every Super Admin.
    conn.execute(
        "UPDATE spaces SET owner = NULL WHERE owner = ?1",
        [caller.id.to_string()],
    )?;
    let mut e = caller.event(Action::MemberChanged);
    e.note = format!("{}: Admin transferred", m.name);
    app.record(&conn, e)?;
    tx.commit()?;
    let m = member(&conn, to)?.ok_or_else(|| ApiErr::not_found("member"))?;
    Ok(Json(view(&conn, &m)?))
}

async fn invite(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<NewInvite>,
) -> Res<InviteReply> {
    caller.can(Perm::Manage)?;
    if is_admin_role(&req.role) && !caller.role.can(Perm::Admins) {
        return Err(ApiErr::forbidden("Only an Admin invites an admin."));
    }
    let email = req.email.trim();
    if !email.contains('@') {
        return Err(ApiErr::bad("Enter an e-mail address."));
    }
    let (id, code) = {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        if !db::roles(&conn).iter().any(|r| r.id == req.role) {
            return Err(ApiErr::bad("No such role."));
        }
        for s in &req.spaces {
            guard_reserved(&conn, &caller, *s)?;
        }
        if members(&conn)?
            .iter()
            .any(|m| m.email.eq_ignore_ascii_case(email))
        {
            return Err(ApiErr::bad("Already a member."));
        }
        let at = now();
        let made = create_invite(
            &conn,
            &app.cert,
            req.name.trim(),
            email,
            &req.role,
            &req.spaces,
            Some(caller.id),
            at,
            req.secret.as_ref(),
        )?;
        // Mockup 58a: how long the code works, groups to add the member to.
        conn.execute(
            "UPDATE invites SET expires = ?2, groups = ?3 WHERE id = ?1",
            params![
                made.0.to_string(),
                invite_expiry(at, req.days, req.forever),
                serde_json::to_string(&req.groups).expect("ids")
            ],
        )?;
        let mut e = caller.event(Action::Invited);
        e.note = email.to_owned();
        app.record(&conn, e)?;
        made
    };
    // Shared folder (D-78): the code is the inviting app's; nothing is sent from a replay.
    if req.secret.is_some() || crate::local::replaying().is_some() {
        return Ok(Json(InviteReply {
            id,
            code: String::new(),
            emailed: false,
        }));
    }
    // E-mail retired (D-195): the admin passes the code on.
    Ok(Json(InviteReply {
        id,
        code,
        emailed: false,
    }))
}

/// An admin's app added a new member to the groups their invitation named (mockup 58a).
async fn groups_done(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    conn.execute(
        "DELETE FROM join_groups WHERE member = ?1",
        [req.id.to_string()],
    )?;
    Ok(Json(PushReply::default()))
}

/// When a code made at `at` stops working (mockup 58a): `days` (1 to 365, default 7) or never.
fn invite_expiry(at: i64, days: Option<u32>, forever: bool) -> i64 {
    if forever {
        seamline_proto::org::NO_EXPIRY
    } else {
        at + i64::from(days.unwrap_or(INVITE_DAYS as u32).clamp(1, 365)) * 86_400
    }
}

/// "Add a device" (D-193, mockup 58d): a code that adds another computer to a member. The
/// member makes it from the role Member up (Add, edit); for someone else, who manages members.
async fn device_invite(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::DeviceInvite>,
) -> Res<InviteReply> {
    caller.full()?;
    if crate::local::replaying().is_some() {
        return Err(ApiErr::bad(
            "Another computer joins a shared folder organization with its own invitation.",
        ));
    }
    let (id, code) = {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = member(&conn, req.member)?.filter(|m| m.revoked.is_none()) else {
            return Err(ApiErr::not_found("No such member."));
        };
        if m.id == caller.id {
            if !caller.role.can(Perm::Edit) {
                return Err(ApiErr::forbidden(
                    "Your role does not allow adding a computer.",
                ));
            }
        } else {
            caller.can(Perm::Manage)?;
            if is_admin_role(&m.role) && !caller.role.can(Perm::Admins) {
                return Err(ApiErr::forbidden(
                    "Only an Admin adds a computer to an admin.",
                ));
            }
        }
        let at = now();
        // No role: it stays out of the invitations listed (the member is in already).
        let made = create_invite(
            &conn,
            &app.cert,
            &m.name,
            &m.email,
            "",
            &[],
            Some(caller.id),
            at,
            None,
        )?;
        conn.execute(
            "UPDATE invites SET expires = ?2, member = ?3 WHERE id = ?1",
            params![
                made.0.to_string(),
                invite_expiry(at, req.days, req.forever),
                m.id.to_string()
            ],
        )?;
        let mut e = caller.event(Action::Invited);
        e.note = format!("{}: another computer", m.name);
        app.record(&conn, e)?;
        made
    };
    // E-mail retired (D-195): the admin passes the code on.
    Ok(Json(InviteReply {
        id,
        code,
        emailed: false,
    }))
}

async fn revoke_invite(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    guard_invite(&conn, &caller, &req.id.to_string())?;
    conn.execute("DELETE FROM invites WHERE id = ?1", [req.id.to_string()])?;
    Ok(Json(PushReply::default()))
}

async fn renew_invite(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<RenewInvite>,
) -> Res<InviteReply> {
    caller.can(Perm::Manage)?;
    let token: [u8; 10] = random_bytes().map_err(|_| ApiErr::bad("random"))?;
    {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        guard_invite(&conn, &caller, &req.id.to_string())?;
        let t = now();
        let (hash, proof) = match &req.secret {
            Some(s) => (s.token_hash, s.proof_key),
            None => (
                sha256(&token),
                crate::local::invite_proof(&token).verifying_key().0,
            ),
        };
        // A code that never expired keeps not expiring; the others start their days again.
        let (created, expires): (i64, i64) = conn
            .query_row(
                "SELECT created, expires FROM invites WHERE id = ?1",
                [req.id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ApiErr::not_found("No such invitation."))?;
        let until = if expires == seamline_proto::org::NO_EXPIRY {
            expires
        } else {
            t + (expires - created).max(86_400)
        };
        if conn.execute(
            "UPDATE invites SET token_hash = ?2, created = ?3, expires = ?4, proof_key = ?5 WHERE id = ?1",
            params![req.id.to_string(), &hash[..], t, until, &proof[..]],
        )? != 1
        {
            return Err(ApiErr::not_found("No such invitation."));
        }
    }
    if req.secret.is_some() || crate::local::replaying().is_some() {
        return Ok(Json(InviteReply {
            id: req.id,
            code: String::new(),
            emailed: false,
        }));
    }
    let code = crate::code_for(token, &app.cert);
    Ok(Json(InviteReply {
        id: req.id,
        code,
        emailed: false,
    }))
}

async fn set_roles(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Vec<Role>>,
) -> Res<Vec<Role>> {
    caller.can(Perm::Admins)?;
    if !valid_roles(&req) {
        return Err(ApiErr::bad(
            "Each role needs its own name; Admin cannot change.",
        ));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let ids: BTreeSet<&str> = req.iter().map(|r| r.id.as_str()).collect();
    // S-19: a code for another computer names no role, one out of date gives none: they do not
    // hold the roles any more (no role could be changed once such a code had been made).
    let mut st = conn.prepare(
        "SELECT role FROM members WHERE revoked IS NULL
         UNION SELECT role FROM invites WHERE role != '' AND expires > ?1",
    )?;
    // The replays of a shared folder keep the rule every copy knew.
    let from = if crate::local::replaying().is_some() {
        0
    } else {
        now()
    };
    let used: Vec<String> = st
        .query_map([from], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    if used.iter().any(|u| !ids.contains(u.as_str())) {
        return Err(ApiErr::bad(
            "A role still given to someone cannot be removed.",
        ));
    }
    db::meta_set_json(&conn, "roles", &req)?;
    app.record(&conn, caller.event(Action::RolesChanged))?;
    Ok(Json(req))
}

async fn set_policy(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Policy>,
) -> Res<Policy> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let before = db::policy(&conn);
    // D-67: sign-in and log rules are the Super Admin's unless delegated.
    if !before.same_rules(&req) {
        caller.can(Perm::Rules)?;
    }
    db::meta_set_json(&conn, "policy", &req)?;
    // D-79, D-98: a PIN of another length, or a password in place of a PIN, is no longer the
    // secret: set again before it is asked.
    if req.access.length != before.access.length || req.access.with != before.access.with {
        db::meta_del(&conn, "pin")?;
        conn.execute("DELETE FROM pin_ok", [])?;
    }
    // Written even when the new policy records nothing, so turning the log off is visible.
    if before.record_activity {
        app.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append(&conn, &caller.event(Action::PolicyChanged))?;
    } else {
        app.record(&conn, caller.event(Action::PolicyChanged))?;
    }
    Ok(Json(req))
}

// ---------- Activity log ----------

async fn report(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Report>,
) -> Res<PushReply> {
    caller.full()?;
    if !req.action.from_client() {
        return Err(ApiErr::bad("The server writes this event itself."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = req.space
        && !in_space(&conn, s, caller.id)?
    {
        return Err(ApiErr::forbidden("Not shared with you."));
    }
    if req.action == Action::Exported {
        let m = member(&conn, caller.id)?.ok_or_else(|| ApiErr::not_found("member"))?;
        if !(m.export || is_admin_role(&m.role)) {
            return Err(ApiErr::forbidden(
                "Your organization does not let you export its passwords.",
            ));
        }
    }
    let mut e = caller.event(req.action);
    e.space = req.space;
    e.item = req.item;
    e.detail = req.detail;
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

/// The log's lines, newest first, from `after` on and older than `before`; at most `limit`.
fn log_lines(
    conn: &Connection,
    after: Option<i64>,
    before: Option<u64>,
    limit: Option<usize>,
) -> rusqlite::Result<Vec<String>> {
    let mut st = conn
        .prepare("SELECT record FROM log WHERE at >= ?1 AND seq < ?2 ORDER BY seq DESC LIMIT ?3")?;
    st.query_map(
        params![
            after.unwrap_or(i64::MIN),
            before.map_or(i64::MAX, |b| i64::try_from(b).unwrap_or(i64::MAX)),
            limit.map_or(-1, |l| l as i64)
        ],
        |r| r.get(0),
    )?
    .collect()
}

fn event_in(line: &str) -> Option<Event> {
    let r: seamline_proto::journal::Record = serde_json::from_str(line).ok()?;
    let mut e: Event = serde_json::from_slice(&r.payload).ok()?;
    e.seq = r.seq;
    Some(e)
}

async fn query_log(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(q): Json<LogQuery>,
) -> Res<LogPage> {
    caller.can(Perm::Audit)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let hidden: BTreeSet<SpaceId> = if caller.role.can(Perm::Admins) {
        BTreeSet::new()
    } else {
        let mut st = conn.prepare(
            "SELECT id FROM spaces WHERE reserved = 1 AND id NOT IN (SELECT space FROM access WHERE member = ?1)",
        )?;
        st.query_map([caller.id.to_string()], |r| r.get::<_, String>(0))?
            .filter_map(|r| r.ok())
            .filter_map(|s| s.parse().ok().map(SpaceId))
            .collect()
    };
    let limit = q.limit.clamp(1, 5000) as usize;
    // S-19: the lines read, then opened once the file is free for the others (a long log takes
    // seconds on a NAS); only the page asked for when nothing is filtered inside them.
    let plain = q.member.is_none() && q.action.is_none() && q.space.is_none() && hidden.is_empty();
    if plain {
        let total: i64 = conn.query_row(
            "SELECT count(*) FROM log WHERE at >= ?1",
            [q.after.unwrap_or(i64::MIN)],
            |r| r.get(0),
        )?;
        let lines = log_lines(&conn, q.after, q.before, Some(limit))?;
        drop(conn);
        return Ok(Json(LogPage {
            events: lines.iter().filter_map(|l| event_in(l)).collect(),
            total: total as u64,
        }));
    }
    let lines = log_lines(&conn, q.after, None, None)?;
    drop(conn);
    let all: Vec<Event> = lines
        .iter()
        .filter_map(|l| event_in(l))
        .filter(|e| e.space.is_none_or(|s| !hidden.contains(&s)))
        .filter(|e| q.member.is_none() || e.member == q.member)
        .filter(|e| q.action.is_none() || Some(e.action) == q.action)
        .filter(|e| q.space.is_none() || e.space == q.space)
        .collect();
    let total = all.len() as u64;
    let events = all
        .into_iter()
        .filter(|e| q.before.is_none_or(|b| e.seq < b))
        .take(limit)
        .collect();
    Ok(Json(LogPage { events, total }))
}

async fn verify_log(State(app): State<Arc<App>>, caller: Caller) -> Res<Integrity> {
    caller.can(Perm::Audit)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let rep = app
        .log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .verify(&conn, now())?;
    db::meta_set_json(&conn, "integrity", &rep)?;
    Ok(Json(rep))
}

// ---------- Backups ----------

/// A copy of the server's file made for one answer, erased once it is sent.
struct Passing(std::path::PathBuf);

impl Drop for Passing {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A file sent as it is read, a piece at a time, whatever its size (S-20); `passing`: erased
/// once sent.
fn send_file(
    path: &std::path::Path,
    passing: Option<Passing>,
) -> Result<axum::response::Response, ApiErr> {
    use std::io::Read;
    let bad = |e: std::io::Error| ApiErr::bad(&e.to_string());
    let file = std::fs::File::open(path).map_err(bad)?;
    let len = file.metadata().map_err(bad)?.len();
    // (The file is closed before the copy is erased: Windows asks for it.)
    let pieces = futures_util::stream::unfold(Some((file, passing)), |state| async move {
        let (mut file, passing) = state?;
        let mut buf = vec![0u8; 1 << 20];
        match file.read(&mut buf) {
            Ok(0) => {
                drop(file);
                drop(passing);
                None
            }
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(axum::body::Bytes::from(buf)), Some((file, passing))))
            }
            Err(e) => Some((Err(e), None)),
        }
    });
    let mut r = axum::response::Response::new(axum::body::Body::from_stream(pieces));
    r.headers_mut().insert(
        axum::http::header::CONTENT_LENGTH,
        axum::http::HeaderValue::from(len),
    );
    Ok(r)
}

/// One of the server's own backups, as `backup` sends its copy.
pub(crate) fn send_backup(path: &std::path::Path) -> Result<axum::response::Response, ApiErr> {
    send_file(path, None)
}

/// A copy of the whole server file (only sealed data, but also the server's certificate key and
/// the members' authenticator keys: the app seals it with the backup key before keeping it).
async fn backup(
    State(app): State<Arc<App>>,
    caller: Caller,
) -> Result<axum::response::Response, ApiErr> {
    caller.can(Perm::Backups)?;
    {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        app.record(&conn, caller.event(Action::BackedUp))?;
    }
    let tmp = app
        .dir
        .join(format!("snapshot-{}.db", uuid::Uuid::new_v4()));
    let passing = Passing(tmp.clone());
    app.copy_into(&tmp).map_err(ApiErr::from)?;
    send_file(&tmp, Some(passing))
}

/// Puts back a copy made by `backup` (same organization only). The current file is kept beside
/// it as `server.db.before-restore`.
async fn restore(
    State(app): State<Arc<App>>,
    caller: Caller,
    body: axum::body::Body,
) -> Res<PushReply> {
    use futures_util::StreamExt;
    use std::io::Write;
    // Nothing is written before the right to restore is known.
    may_restore(&caller)?;
    let tmp = Passing(restore_place(&app));
    let bad = |e: String| ApiErr::bad(&e);
    // S-20: written as it comes, whatever its size (256 MiB at most before, held in memory).
    let mut file = std::fs::File::create(&tmp.0).map_err(|e| bad(e.to_string()))?;
    let mut body = body.into_data_stream();
    while let Some(piece) = body.next().await {
        let piece = piece.map_err(|e| bad(e.to_string()))?;
        file.write_all(&piece).map_err(|e| bad(e.to_string()))?;
    }
    file.sync_all().map_err(|e| bad(e.to_string()))?;
    drop(file);
    restore_from(&app, &caller, &tmp.0)
}

fn may_restore(caller: &Caller) -> Result<(), ApiErr> {
    caller.can(Perm::Admins)?;
    if !caller.role.is_admin() {
        return Err(ApiErr::forbidden("Administrators only."));
    }
    Ok(())
}

/// Where a backup waits before it takes the place of the server's file (same disk).
fn restore_place(app: &App) -> std::path::PathBuf {
    app.dir.join(format!("restore-{}.db", uuid::Uuid::new_v4()))
}

/// [`restore`] of one of the server's own backups (0.5.4), which stays where it is.
pub(crate) fn restore_backup(
    app: &Arc<App>,
    caller: &Caller,
    backup: &std::path::Path,
) -> Res<PushReply> {
    may_restore(caller)?;
    let tmp = Passing(restore_place(app));
    std::fs::copy(backup, &tmp.0).map_err(|e| ApiErr::bad(&e.to_string()))?;
    restore_from(app, caller, &tmp.0)
}

/// The backup in `tmp`, checked, then in the place of the server's file.
fn restore_from(app: &Arc<App>, caller: &Caller, tmp: &std::path::Path) -> Res<PushReply> {
    let check = (|| -> Result<(), ApiErr> {
        let other = Connection::open(tmp)?;
        let ok: String = other.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        let same = db::meta_get(&other, "org_id")?;
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        if ok != "ok" || same.is_none() || same != db::meta_get(&conn, "org_id")? {
            return Err(ApiErr::bad(
                "This backup is not one of this organization's.",
            ));
        }
        if db::meta_get(&other, "cert")? != db::meta_get(&conn, "cert")? {
            return Err(ApiErr::bad(
                "This backup was made with another server key: restore it with `seamline-server restore`.",
            ));
        }
        // Audit S-18: its activity log must verify (signatures and chain), as this one does.
        let integrity = app
            .log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify(&other, now())?;
        if !integrity.intact {
            return Err(ApiErr::bad(
                "This backup's activity log does not verify: it was changed after it was made.",
            ));
        }
        Ok(())
    })();
    check?;
    let mut conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    // Audit S-18: members removed since the backup stay removed.
    let removed: Vec<(String, i64)> = conn
        .prepare("SELECT id, revoked FROM members WHERE revoked IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let path = app.dir.join(crate::DB_FILE);
    let keep = app.dir.join(format!("{}.before-restore", crate::DB_FILE));
    // S-19: what was written since the backup, and how far the change numbers went.
    let was = db::seq(&conn)?;
    let known: Vec<(String, String, String)> = conn
        .prepare("SELECT kind, id, space FROM records")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    // Close the current connection before the files move.
    let placeholder = Connection::open_in_memory()?;
    let old = std::mem::replace(&mut *conn, placeholder);
    let _ = old.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
    drop(old);
    let _ = std::fs::remove_file(&keep);
    let moved = std::fs::rename(&path, &keep).and_then(|_| std::fs::rename(tmp, &path));
    for s in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(app.dir.join(format!("{}{s}", crate::DB_FILE)));
    }
    if let Err(e) = moved {
        let _ = std::fs::rename(&keep, &path);
        *conn = db::open(&path)?;
        return Err(ApiErr::bad(&e.to_string()));
    }
    *conn = db::open(&path)?;
    app.log
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .reload(&conn)?;
    if crate::local::replaying().is_none() {
        db::restamp(&conn, was, &known, now())?;
    }
    let mut kept_out = 0;
    for (id, at) in &removed {
        let back = conn.execute(
            "UPDATE members SET revoked = ?2 WHERE id = ?1 AND revoked IS NULL",
            params![id, at],
        )?;
        if back == 1 {
            kept_out += 1;
            for t in ["sessions", "remembered", "admin_keys", "super_keys"] {
                conn.execute(&format!("DELETE FROM {t} WHERE member = ?1"), [id])?;
            }
            if let Ok(uuid) = uuid::Uuid::parse_str(id) {
                let m = MemberId(uuid);
                let spaces = spaces_of(&conn, m)?;
                drop_access(&conn, m, &spaces)?;
            }
            // Their other computers' keys (their copies go with them) and their waiting groups.
            for t in ["member_keys", "join_groups"] {
                conn.execute(&format!("DELETE FROM {t} WHERE member = ?1"), [id])?;
            }
            drop_invites(&conn, id)?;
        }
    }
    let mut e = caller.event(Action::BackedUp);
    e.note = if kept_out == 0 {
        "Restored".into()
    } else {
        format!("Restored · {kept_out} member(s) removed since the backup kept out")
    };
    app.record(&conn, e)?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

// ---------- Profile, devices, spaces (D-60) ----------

/// My calendar published as a link (D-163): stored as given (the member chose to show it to
/// anyone holding the link), found again by the hash of its secret token.
/// D-251: the next number of a counter (Reelin's invoices and projects), given once: the
/// counter goes up in one statement, at least to `floor`. A member who may add items asks it.
/// S-06: with a `key`, the number given for it is kept, and asking again gives it back.
async fn next_number(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::NextNumber>,
) -> Res<seamline_proto::org::NumberReply> {
    caller.full()?;
    if !caller.role.can(Perm::Edit) {
        return Err(ApiErr::forbidden("Your role does not allow adding items."));
    }
    if !seamline_proto::org::counter_name_ok(&req.name) {
        return Err(ApiErr::bad("Bad counter name."));
    }
    if req
        .key
        .as_deref()
        .is_some_and(|k| !seamline_proto::org::counter_key_ok(k))
    {
        return Err(ApiErr::bad("Bad counter key."));
    }
    let mut conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let tx = conn.transaction()?;
    if let Some(key) = &req.key {
        let given: Option<i64> = tx
            .query_row(
                "SELECT value FROM counter_keys WHERE name = ?1 AND key = ?2",
                params![req.name, key],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(value) = given {
            return Ok(Json(seamline_proto::org::NumberReply {
                value,
                again: true,
            }));
        }
    }
    let value: i64 = tx.query_row(
        "INSERT INTO counters (name, value) VALUES (?1, max(?2, 1))
         ON CONFLICT(name) DO UPDATE SET value = max(value + 1, ?2)
         RETURNING value",
        params![req.name, req.floor],
        |r| r.get(0),
    )?;
    if let Some(key) = &req.key {
        tx.execute(
            "INSERT INTO counter_keys (name, key, value, at) VALUES (?1, ?2, ?3, ?4)",
            params![req.name, key, value, now()],
        )?;
    }
    tx.commit()?;
    Ok(Json(seamline_proto::org::NumberReply {
        value,
        again: false,
    }))
}

/// S-06: the counters and their last number, for any member (no record in them, only how far
/// each series went).
async fn counters(
    State(app): State<Arc<App>>,
    caller: Caller,
) -> Res<seamline_proto::org::CountersReply> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let mut st = conn.prepare("SELECT name, value FROM counters ORDER BY name")?;
    let counters = st
        .query_map([], |r| {
            Ok(seamline_proto::org::CounterView {
                name: r.get(0)?,
                value: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(seamline_proto::org::CountersReply { counters }))
}

async fn publish_calendar(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<PublishCalendar>,
) -> Res<serde_json::Value> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    match req.ics {
        None => {
            conn.execute(
                "DELETE FROM published WHERE member = ?1",
                [caller.id.to_string()],
            )?;
        }
        Some(ics) => {
            let token = req.token.trim();
            if token.len() < 20 || !token.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Err(ApiErr::bad("Bad link."));
            }
            if ics.len() > PUBLISHED_MAX || !ics.starts_with("BEGIN:VCALENDAR") {
                return Err(ApiErr::bad("The calendar is too large."));
            }
            conn.execute(
                "INSERT INTO published(member, token_hash, ics, updated) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(member) DO UPDATE SET token_hash = excluded.token_hash,
                 ics = excluded.ics, updated = excluded.updated",
                params![
                    caller.id.to_string(),
                    sha256(token.as_bytes()).to_vec(),
                    ics.into_bytes(),
                    now()
                ],
            )?;
        }
    }
    Ok(Json(serde_json::json!({})))
}

/// `GET /cal/<token>.ics`: a published calendar, to anyone holding its link (no session).
async fn published_calendar(
    State(app): State<Arc<App>>,
    axum::extract::Path(file): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let token = file.strip_suffix(".ics").unwrap_or(&file);
    let found: Option<Vec<u8>> = {
        let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT p.ics FROM published p JOIN members m ON m.id = p.member
             WHERE p.token_hash = ?1 AND m.revoked IS NULL",
            [sha256(token.as_bytes()).to_vec()],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    };
    match found {
        Some(ics) => (
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "text/calendar; charset=utf-8",
                ),
                (axum::http::header::CACHE_CONTROL, "private, max-age=900"),
            ],
            ics,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn profile(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<ProfileChange>,
) -> Res<MemberView> {
    caller.full()?;
    let name = req.name.trim();
    let email = req.email.trim();
    if name.is_empty() {
        return Err(ApiErr::bad("Enter your name."));
    }
    // The e-mail is optional: none given, the member keeps the one the organization has.
    if !email.is_empty() && !email.contains('@') {
        return Err(ApiErr::bad("Enter an e-mail address."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if !email.is_empty()
        && members(&conn)?
            .iter()
            .any(|m| m.id != caller.id && m.email.eq_ignore_ascii_case(email))
    {
        return Err(ApiErr::bad("Another member has this e-mail address."));
    }
    // D-101: the photo of the profile, kept beside the member.
    if let Some(photo) = &req.photo {
        let key = format!("photo:{}", caller.id);
        if photo.is_empty() {
            db::meta_del(&conn, &key)?;
        } else if !photo.starts_with("data:image/") || photo.len() > PHOTO_MAX {
            return Err(ApiErr::bad("The photo is too large."));
        } else {
            db::meta_set_json(&conn, &key, photo)?;
        }
    }
    if email.is_empty() {
        conn.execute(
            "UPDATE members SET name = ?2 WHERE id = ?1",
            params![caller.id.to_string(), name],
        )?;
    } else {
        conn.execute(
            "UPDATE members SET name = ?2, email = ?3 WHERE id = ?1",
            params![caller.id.to_string(), name, email],
        )?;
    }
    let m = member(&conn, caller.id)?.ok_or_else(|| ApiErr::not_found("member"))?;
    Ok(Json(view(&conn, &m)?))
}

async fn devices(State(app): State<Arc<App>>, caller: Caller) -> Res<Vec<DeviceView>> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    let me = caller.id.to_string();
    let mut out: Vec<DeviceView> = vec![];
    let mut st = conn.prepare(
        "SELECT device, max(last) FROM sessions WHERE member = ?1 AND expires > ?2 GROUP BY device",
    )?;
    for r in st.query_map(params![me, t], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (device, last) = r?;
        out.push(DeviceView {
            current: device == caller.device,
            device,
            last_active: last,
            remembered_until: None,
        });
    }
    let mut st = conn.prepare(
        "SELECT device, max(expires) FROM remembered WHERE member = ?1 AND expires > ?2 AND device != '' GROUP BY device",
    )?;
    for r in st.query_map(params![me, t], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (device, until) = r?;
        match out.iter_mut().find(|d| d.device == device) {
            Some(d) => d.remembered_until = Some(until),
            None => out.push(DeviceView {
                current: device == caller.device,
                device,
                last_active: 0,
                remembered_until: Some(until),
            }),
        }
    }
    out.sort_by_key(|d| (!d.current, std::cmp::Reverse(d.last_active)));
    Ok(Json(out))
}

async fn sign_out(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<DeviceRef>,
) -> Res<PushReply> {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let me = caller.id.to_string();
    conn.execute(
        "DELETE FROM sessions WHERE member = ?1 AND device = ?2",
        [&me, &req.device],
    )?;
    conn.execute(
        "DELETE FROM remembered WHERE member = ?1 AND device = ?2",
        [&me, &req.device],
    )?;
    let mut e = caller.event(Action::SignedOut);
    e.note = req.device.clone();
    app.record(&conn, e)?;
    Ok(Json(PushReply::default()))
}

async fn update_space(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<SpaceUpdate>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if !has_key(&conn, req.id, caller.id)? {
        return Err(ApiErr::forbidden("You do not hold this space's key."));
    }
    guard_reserved(&conn, &caller, req.id)?;
    conn.execute(
        "UPDATE spaces SET sealed = ?2 WHERE id = ?1",
        params![req.id.to_string(), req.sealed],
    )?;
    let mut e = caller.event(Action::SpaceRenamed);
    e.space = Some(req.id);
    app.record(&conn, e)?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

/// Erases a space and everything in it, for every member.
async fn delete_space(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<IdOnly>,
) -> Res<PushReply> {
    caller.can(Perm::Manage)?;
    let id = SpaceId(req.id).to_string();
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if !space_exists(&conn, SpaceId(req.id))? {
        return Err(ApiErr::not_found("No such space."));
    }
    guard_reserved(&conn, &caller, SpaceId(req.id))?;
    let mut only = only_spaces(&conn)?;
    if only
        .iter()
        .any(|(u, s)| s.0 == req.id && KEPT_SPACES.contains(&u.as_str()))
    {
        return Err(ApiErr::forbidden(
            "This space holds what the whole organization shares: it stays.",
        ));
    }
    let tx = conn.unchecked_transaction()?;
    only.retain(|_, s| s.0 != req.id);
    db::meta_set_json(&conn, ONLY, &only)?;
    for t in ["versions", "records", "purged", "access"] {
        conn.execute(&format!("DELETE FROM {t} WHERE space = ?1"), [&id])?;
    }
    conn.execute("DELETE FROM spaces WHERE id = ?1", [&id])?;
    let mut e = caller.event(Action::SpaceDeleted);
    e.space = Some(SpaceId(req.id));
    app.record(&conn, e)?;
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

// ---------- Reserved spaces and the Super Admin key (D-61) ----------

async fn reserve(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<Reserve>,
) -> Res<PushReply> {
    caller.can(Perm::Admins)?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let row: Option<(String, Option<Vec<u8>>)> = conn
        .query_row(
            "SELECT mode, org_wrapped FROM spaces WHERE id = ?1",
            [req.id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((mode, org_wrapped)) = row else {
        return Err(ApiErr::not_found("No such space."));
    };
    if req.reserved && (mode != "end_to_end" || org_wrapped.is_some()) {
        return Err(ApiErr::bad("Re-encrypt it end-to-end first."));
    }
    // D-207: released by its owner only (or any Super Admin once it has none); reserved, it
    // becomes the caller's.
    guard_reserved(&conn, &caller, req.id)?;
    if req.reserved && !in_space(&conn, req.id, caller.id)? {
        return Err(ApiErr::bad("Be a member of the space to reserve it."));
    }
    conn.execute(
        "UPDATE spaces SET reserved = ?2, owner = ?3, super_wrapped = NULL WHERE id = ?1",
        params![
            req.id.to_string(),
            req.reserved,
            req.reserved.then(|| caller.id.to_string())
        ],
    )?;
    let mut e = caller.event(Action::SpaceReserved);
    e.space = Some(req.id);
    e.note = if req.reserved {
        "Reserved"
    } else {
        "Not reserved"
    }
    .into();
    app.record(&conn, e)?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

/// S-07: the owner of a reserved space (or any Super Admin once it has none) hands it to
/// another Super Admin who is already in it; keys do not change (the new owner holds one, the
/// copy for the Super Admin key stays valid).
async fn set_owner(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::SetOwner>,
) -> Res<PushReply> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if !is_reserved(&conn, req.space)? {
        return Err(ApiErr::bad("Only a reserved space has an owner."));
    }
    guard_reserved(&conn, &caller, req.space)?;
    let to = member(&conn, req.owner)?;
    if !to.is_some_and(|m| m.revoked.is_none() && m.role == SUPER_ADMIN) {
        return Err(ApiErr::bad("The new owner must be a Super Admin."));
    }
    if !in_space(&conn, req.space, req.owner)? {
        return Err(ApiErr::bad("The new owner must be a member of the space."));
    }
    conn.execute(
        "UPDATE spaces SET owner = ?2 WHERE id = ?1",
        params![req.space.to_string(), req.owner.to_string()],
    )?;
    let mut e = caller.event(Action::SpaceReserved);
    e.space = Some(req.space);
    e.item = Some(format!("member/{}", req.owner));
    e.note = "Owner changed".into();
    app.record(&conn, e)?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

/// D-207: a holder of a reserved space's key leaves its copy for the Super Admin key, given to
/// the Super Admins only once the space has no owner any more.
async fn escrow(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<seamline_proto::org::Escrow>,
) -> Res<PushReply> {
    caller.full()?;
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    if !is_reserved(&conn, req.space)? {
        return Err(ApiErr::bad("Only a reserved space has this copy."));
    }
    if !has_key(&conn, req.space, caller.id)? {
        return Err(ApiErr::forbidden("You do not hold this space's key."));
    }
    if key_gen(&conn, req.space)? != Some(req.key_gen) {
        return Err(ApiErr::bad("The space changed meanwhile; try again."));
    }
    conn.execute(
        "UPDATE spaces SET super_wrapped = ?2 WHERE id = ?1",
        params![req.space.to_string(), req.wrapped],
    )?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused: vec![],
        ..Default::default()
    }))
}

async fn super_keys(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<SuperKeys>,
) -> Res<PushReply> {
    caller.can(Perm::Admins)?;
    if !caller.role.is_super() {
        return Err(ApiErr::forbidden("Admins only."));
    }
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let tx = conn.unchecked_transaction()?;
    let holds = conn
        .prepare("SELECT 1 FROM super_keys WHERE member = ?1")?
        .exists([caller.id.to_string()])?;
    match (&req.super_public, db::meta_get(&conn, "super_public")?) {
        (Some(p), None) if p.len() == 32 => db::meta_set(&conn, "super_public", p)?,
        (Some(_), _) => return Err(ApiErr::bad("The Admin key is already set.")),
        (None, None) => return Err(ApiErr::bad("No Admin key yet.")),
        (None, Some(_)) if !holds => {
            return Err(ApiErr::forbidden("You do not hold the Admin key."));
        }
        _ => {}
    }
    let mut refused = vec![];
    for w in req.wraps {
        let sup =
            member(&conn, w.member)?.is_some_and(|m| m.role == SUPER_ADMIN && m.revoked.is_none());
        let ok = sup
            && match wrap_other(&conn, &w)? {
                Some(k) => keep_other(&conn, "key_super", w.member, k, &w.wrapped)?,
                None => {
                    conn.execute(
                        "INSERT OR IGNORE INTO super_keys(member, wrapped) VALUES (?1, ?2)",
                        params![w.member.to_string(), w.wrapped],
                    )? == 1
                }
            };
        if !ok {
            refused.push((String::new(), w.member.to_string()));
        }
    }
    tx.commit()?;
    Ok(Json(PushReply {
        seq: db::seq(&conn)?,
        refused,
        ..Default::default()
    }))
}

/// Mockup 60a (D-197): the server updated by itself, at a Super Admin's request.
#[derive(serde::Deserialize)]
struct UpdateAsk {
    version: String,
}

async fn update_server(
    State(app): State<Arc<App>>,
    caller: Caller,
    Json(req): Json<UpdateAsk>,
) -> Res<crate::selfupdate::Status> {
    caller.can(Perm::Admins)?;
    if crate::local::replaying().is_some() {
        return Err(ApiErr::bad("A shared folder has no server to update."));
    }
    own_server(&app)?;
    let v = req.version.trim().trim_start_matches('v').to_owned();
    if v.is_empty()
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(ApiErr::bad("Which version?"));
    }
    if crate::selfupdate::status().state == "downloading" {
        return Ok(Json(crate::selfupdate::status()));
    }
    note_update(&app, &caller, &v);
    crate::selfupdate::start(v, crate::selfupdate::api());
    Ok(Json(crate::selfupdate::status()))
}

/// Where the archive brought by the app comes from (S-10).
#[derive(serde::Deserialize)]
struct GivenArchive {
    version: String,
    /// The archive's name on GitHub (`Seamline-Server-<v>-<sha>.zip`).
    name: String,
    /// Its line of `SHA256SUMS` (hex).
    sum: String,
}

async fn update_server_given(
    State(app): State<Arc<App>>,
    caller: Caller,
    axum::extract::Query(q): axum::extract::Query<GivenArchive>,
    body: axum::body::Bytes,
) -> Res<crate::selfupdate::Status> {
    caller.can(Perm::Admins)?;
    if crate::local::replaying().is_some() {
        return Err(ApiErr::bad("A shared folder has no server to update."));
    }
    own_server(&app)?;
    let v = q.version.trim().trim_start_matches('v').to_owned();
    let fine = |x: &str| {
        !x.is_empty()
            && x.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    };
    if !fine(&v) || !fine(&q.name) || q.sum.len() != 64 {
        return Err(ApiErr::bad("Which version?"));
    }
    if crate::selfupdate::status().state == "downloading" {
        return Ok(Json(crate::selfupdate::status()));
    }
    note_update(&app, &caller, &v);
    crate::selfupdate::start_given(v, q.name, q.sum, body.to_vec());
    Ok(Json(crate::selfupdate::status()))
}

/// S-19: the program is the whole server's: the admins of an organization it hosts (S-08) do not
/// replace it.
fn own_server(app: &App) -> Result<(), ApiErr> {
    if app.prefix.is_empty() {
        Ok(())
    } else {
        Err(ApiErr::forbidden(
            "This server is updated by the admins of its own organization.",
        ))
    }
}

/// 0.5.8: an update asked, in the server's log (the start that follows says it is done).
fn note_update(app: &App, caller: &Caller, to: &str) {
    let conn = app.db.lock().unwrap_or_else(|e| e.into_inner());
    let by = member(&conn, caller.id)
        .ok()
        .flatten()
        .map(|m| m.name)
        .unwrap_or_default();
    crate::serverlog::note(
        &conn,
        "info",
        "Update",
        &format!("{} → {to}", env!("CARGO_PKG_VERSION")),
        "",
        &by,
    );
}

async fn update_status(caller: Caller) -> Res<crate::selfupdate::Status> {
    caller.can(Perm::Admins)?;
    Ok(Json(crate::selfupdate::status()))
}
